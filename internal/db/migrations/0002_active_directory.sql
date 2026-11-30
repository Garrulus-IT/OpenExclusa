-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Active Directory (0.1.0): Eine Anbindung je Mandant dient der
-- Kontenverwaltung. Gelesen und geändert wird nur in freigegebenen
-- Organisationseinheiten; die Freigabe hängt an der objectGUID der OU, nicht
-- am DN (eine umbenannte oder verschobene OU bleibt dieselbe Freigabe, eine
-- neu angelegte OU gleichen Namens nicht).

ALTER TABLE openexclusa.directories ADD COLUMN ad_verwaltung boolean DEFAULT false NOT NULL;
ALTER TABLE openexclusa.directories ADD CONSTRAINT directories_ad_check CHECK (NOT ad_verwaltung OR kind = 'ldap');
CREATE UNIQUE INDEX directories_ad_einmal ON openexclusa.directories (tenant_id) WHERE ad_verwaltung;
GRANT SELECT (ad_verwaltung), INSERT (ad_verwaltung), UPDATE (ad_verwaltung) ON openexclusa.directories TO openexclusa_app;

CREATE TABLE openexclusa.ad_freigaben (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    object_guid bytea NOT NULL,
    dn text NOT NULL,
    modus text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_freigaben_guid_check CHECK (octet_length(object_guid) = 16),
    CONSTRAINT ad_freigaben_dn_check CHECK (char_length(dn) BETWEEN 3 AND 1000 AND dn !~ '[[:cntrl:]]'),
    CONSTRAINT ad_freigaben_modus_check CHECK (modus IN ('lesen', 'schreiben')),
    CONSTRAINT ad_freigaben_einmal UNIQUE (directory_id, object_guid)
);
CREATE INDEX ad_freigaben_tenant ON openexclusa.ad_freigaben (tenant_id);

ALTER TABLE openexclusa.ad_freigaben ENABLE ROW LEVEL SECURITY;
ALTER TABLE openexclusa.ad_freigaben FORCE ROW LEVEL SECURITY;
CREATE POLICY ad_freigaben_select ON openexclusa.ad_freigaben FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.visible_tenants()));
CREATE POLICY ad_freigaben_insert ON openexclusa.ad_freigaben FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND directory_id IN (SELECT d.id FROM openexclusa.directories d WHERE d.tenant_id = ad_freigaben.tenant_id AND d.ad_verwaltung));
CREATE POLICY ad_freigaben_update ON openexclusa.ad_freigaben FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()))
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_freigaben_delete ON openexclusa.ad_freigaben FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_freigaben TO openexclusa_app;
GRANT UPDATE (dn, modus) ON openexclusa.ad_freigaben TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_freigaben_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.freigabe.angelegt',
            jsonb_build_object('freigabe', NEW.id, 'ou', NEW.dn, 'modus', NEW.modus));
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.modus IS DISTINCT FROM OLD.modus THEN
            PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.freigabe.geaendert',
                jsonb_build_object('freigabe', NEW.id, 'ou', NEW.dn, 'modus', NEW.modus));
        END IF;
        RETURN NEW;
    END IF;
    PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.freigabe.entfernt', jsonb_build_object('freigabe', OLD.id, 'ou', OLD.dn));
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_freigaben_audit() FROM PUBLIC;
CREATE TRIGGER ad_freigaben_audit_change AFTER INSERT OR UPDATE ON openexclusa.ad_freigaben
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_freigaben_audit();
CREATE TRIGGER ad_freigaben_audit_delete BEFORE DELETE ON openexclusa.ad_freigaben
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_freigaben_audit();

-- Rolle der angemeldeten Person im Mandanten (über Vererbung von oben):
-- admin vor verwalter vor leser, sonst NULL.
CREATE FUNCTION openexclusa.ad_rolle(p_tenant uuid) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT CASE
        WHEN p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin'])) THEN 'admin'
        WHEN p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['verwalter'])) THEN 'verwalter'
        WHEN p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['leser'])) THEN 'leser'
    END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rolle(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rolle(uuid) TO openexclusa_app;

-- Anbindung für die Kontenverwaltung eines Mandanten. Auch Verwalter und Leser
-- brauchen sie (sie sehen die Anbindung selbst nicht); das Passwort bleibt
-- verschlüsselt und ist an Anbindung, Mandant, Adresse und Dienstkonto
-- gebunden.
CREATE FUNCTION openexclusa.ad_anbindung(p_tenant uuid)
    RETURNS TABLE(id uuid, tenant_id uuid, url text, ca_pem text, bind_dn text, bind_pass_enc bytea, base_dn text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF openexclusa.ad_rolle(p_tenant) IS NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT d.id, d.tenant_id, d.url, d.ca_pem, d.bind_dn, d.bind_pass_enc, d.base_dn
      FROM openexclusa.directories d
     WHERE d.tenant_id = p_tenant AND d.ad_verwaltung AND d.enabled AND d.kind = 'ldap';
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung(uuid) TO openexclusa_app;

-- Protokoll einer Änderung im Verzeichnis. Verwalter dürfen das Audit-Log
-- nicht direkt beschreiben; diese Funktion nimmt nur Aktionen „ad.*“ an und
-- nur, wenn die Person im Mandanten mindestens Verwalter ist.
CREATE FUNCTION openexclusa.ad_protokoll(p_tenant uuid, p_action text, p_details jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF coalesce(openexclusa.ad_rolle(p_tenant), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_action !~ '^ad\.[a-z0-9_.]{1,60}$' THEN
        RAISE EXCEPTION 'ungültige Aktion' USING ERRCODE = '22023';
    END IF;
    PERFORM openexclusa.audit_write(p_tenant, p_action, p_details);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll(uuid, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll(uuid, text, jsonb) TO openexclusa_app;
