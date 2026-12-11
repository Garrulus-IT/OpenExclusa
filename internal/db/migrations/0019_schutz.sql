-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Schutz (0.11.0): Gruppen, die in OpenExclusa eine Rolle vergeben, sind für
-- die Kontenverwaltung tabu, in jeder Anbindung und für jeden Mandanten.

-- Alle Gruppen aus den Zuordnungen Gruppe → Rolle der LDAP-Anbindungen, auch
-- der abgeschalteten (eine Anbindung kann wieder eingeschaltet werden). Alle,
-- nicht nur die des eigenen Mandanten: Mehrere Mandanten können dasselbe
-- Verzeichnis anbinden.
CREATE FUNCTION openexclusa.ad_rollengruppen() RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT g.group_dn
      FROM openexclusa.directory_groups g
      JOIN openexclusa.directories d ON d.id = g.directory_id
     WHERE d.kind = 'ldap'
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rollengruppen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rollengruppen() TO openexclusa_dienst;

-- Schutzliste je Anbindung: Gruppen, Konten und Organisationseinheiten, die
-- OpenExclusa nicht anfasst, zusätzlich zu dem, was es von selbst erkennt.
-- Der Eintrag hängt an der objectGUID (Umbenennen und Verschieben ändern
-- nichts), Name und Grund sind für Menschen. Nur Admins pflegen die Liste.
-- Ein Untermandant erbt die Einträge aller Mandanten über ihm und kann nur
-- eigene ergänzen: Was oben geschützt ist, bleibt unten geschützt.
CREATE TABLE openexclusa.ad_schutz (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    art text NOT NULL,
    object_guid bytea NOT NULL,
    name text NOT NULL,
    grund text DEFAULT '' NOT NULL,
    erstellt_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_schutz_art_check CHECK (art IN ('gruppe', 'konto', 'ou')),
    CONSTRAINT ad_schutz_guid_check CHECK (octet_length(object_guid) = 16),
    CONSTRAINT ad_schutz_name_check CHECK (char_length(name) BETWEEN 1 AND 300 AND name !~ '[[:cntrl:]]'),
    CONSTRAINT ad_schutz_grund_check CHECK (char_length(grund) <= 300 AND grund !~ '[[:cntrl:]]'),
    CONSTRAINT ad_schutz_einmal UNIQUE (directory_id, object_guid)
);
CREATE INDEX ad_schutz_tenant ON openexclusa.ad_schutz (tenant_id);

ALTER TABLE openexclusa.ad_schutz ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_schutz_select ON openexclusa.ad_schutz FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY ad_schutz_insert ON openexclusa.ad_schutz FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND erstellt_von = openexclusa.current_user_id()
                AND directory_id IN (SELECT d.id FROM openexclusa.directories d WHERE d.tenant_id = ad_schutz.tenant_id AND d.ad_verwaltung));
CREATE POLICY ad_schutz_delete ON openexclusa.ad_schutz FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, DELETE ON openexclusa.ad_schutz TO openexclusa_app;
GRANT INSERT (tenant_id, directory_id, art, object_guid, name, grund, erstellt_von) ON openexclusa.ad_schutz TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_schutz_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF (SELECT count(*) FROM openexclusa.ad_schutz WHERE tenant_id = NEW.tenant_id) > 500 THEN
            RAISE EXCEPTION 'Höchstens 500 Einträge in der Schutzliste je Mandant.' USING ERRCODE = '23514';
        END IF;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.schutz.eingetragen',
            jsonb_build_object('eintrag', NEW.id, 'art', NEW.art, 'name', NEW.name, 'grund', NEW.grund,
                               'objekt', encode(NEW.object_guid, 'hex')));
        RETURN NEW;
    END IF;
    -- Wird der Mandant oder die Anbindung gelöscht, gibt es nichts mehr zu
    -- protokollieren (und keinen Mandanten, an dem der Eintrag hinge).
    IF EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.id = OLD.tenant_id) THEN
        PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.schutz.entfernt',
            jsonb_build_object('eintrag', OLD.id, 'art', OLD.art, 'name', OLD.name, 'grund', OLD.grund,
                               'objekt', encode(OLD.object_guid, 'hex')));
    END IF;
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_schutz_audit() FROM PUBLIC;
CREATE TRIGGER ad_schutz_audit_insert AFTER INSERT ON openexclusa.ad_schutz
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_schutz_audit();
CREATE TRIGGER ad_schutz_audit_delete BEFORE DELETE ON openexclusa.ad_schutz
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_schutz_audit();

-- Die Schutzliste, die für einen Mandanten gilt: die eigenen Einträge und die
-- aller Mandanten über ihm (geerbt). Für Admins und Verwalter des Mandanten
-- und für den Dienst (ohne Benutzerkontext), der sie vor jedem Zugriff auf
-- das Verzeichnis liest.
CREATE FUNCTION openexclusa.ad_schutz_wirksam(p_tenant uuid)
        RETURNS TABLE(id uuid, art text, object_guid bytea, name text, grund text, geerbt boolean, created_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT s.id, s.art, s.object_guid, s.name, s.grund, s.tenant_id <> p_tenant, s.created_at
      FROM openexclusa.ad_schutz s
      JOIN openexclusa.tenant_closure c ON c.ancestor = s.tenant_id AND c.descendant = p_tenant
     WHERE openexclusa.current_user_id() IS NULL
        OR p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_schutz_wirksam(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_schutz_wirksam(uuid) TO openexclusa_app, openexclusa_dienst;
