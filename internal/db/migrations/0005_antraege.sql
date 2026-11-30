-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Anträge der Vorgesetzten: Eintritt, Austritt, Änderung. Neue Rolle
-- „antrag“: darf im Mandanten nur Anträge stellen und die eigenen sehen,
-- nichts im Verzeichnis lesen (ad_rolle kennt sie nicht). Verwalter und Admins
-- sehen alle Anträge des Mandanten und entscheiden darüber.

ALTER TABLE openexclusa.role_assignments DROP CONSTRAINT role_assignments_role_check;
ALTER TABLE openexclusa.role_assignments ADD CONSTRAINT role_assignments_role_check
    CHECK (role = ANY (ARRAY['admin'::text, 'verwalter'::text, 'leser'::text, 'antrag'::text]));
ALTER TABLE openexclusa.directory_groups DROP CONSTRAINT directory_groups_check;
ALTER TABLE openexclusa.directory_groups ADD CONSTRAINT directory_groups_check
    CHECK (target_kind = 'tenant_role'::text AND role = ANY (ARRAY['admin'::text, 'verwalter'::text, 'leser'::text, 'antrag'::text]));

-- Wer einen Antrag stellen darf, sieht den Mandanten (Name, Benennungen,
-- freigegebene OUs als Ziel), aber keine Konten: die gehen nur über
-- ad_rolle, und die kennt „antrag“ nicht.
CREATE OR REPLACE FUNCTION openexclusa.visible_tenants() RETURNS SETOF uuid
    LANGUAGE sql STABLE
    AS $$
    SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser', 'antrag'])
$$;

CREATE OR REPLACE FUNCTION openexclusa.my_tenant_roles() RETURNS TABLE(tenant_id uuid, role text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT c.descendant,
           (array_agg(r.role ORDER BY CASE r.role WHEN 'admin' THEN 1 WHEN 'verwalter' THEN 2 WHEN 'leser' THEN 3 ELSE 4 END))[1]
      FROM openexclusa.role_assignments r
      JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
      JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id
     WHERE r.user_id = openexclusa.current_user_id()
     GROUP BY c.descendant
$$;

CREATE TABLE openexclusa.ad_antraege (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    nummer bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    art text NOT NULL,
    status text DEFAULT 'offen' NOT NULL,
    daten jsonb NOT NULL,
    erstellt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    bearbeitet_von uuid REFERENCES openexclusa.users (id),
    bearbeitet_am timestamp with time zone,
    antwort text DEFAULT '' NOT NULL,
    konto_id text DEFAULT '' NOT NULL,
    CONSTRAINT ad_antraege_art_check CHECK (art IN ('eintritt', 'austritt', 'aenderung')),
    CONSTRAINT ad_antraege_status_check CHECK (status IN ('offen', 'erledigt', 'abgelehnt', 'zurueckgezogen')),
    CONSTRAINT ad_antraege_daten_check CHECK (jsonb_typeof(daten) = 'object' AND octet_length(daten::text) <= 8192),
    CONSTRAINT ad_antraege_antwort_check CHECK (char_length(antwort) <= 1000),
    CONSTRAINT ad_antraege_konto_check CHECK (konto_id ~ '^([0-9a-f-]{36})?$')
);
CREATE INDEX ad_antraege_offen ON openexclusa.ad_antraege (tenant_id, status, erstellt_am);
CREATE INDEX ad_antraege_von ON openexclusa.ad_antraege (erstellt_von);

ALTER TABLE openexclusa.ad_antraege ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_antraege_select ON openexclusa.ad_antraege FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR (erstellt_von = openexclusa.current_user_id() AND tenant_id IN (SELECT openexclusa.visible_tenants())));
CREATE POLICY ad_antraege_insert ON openexclusa.ad_antraege FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'antrag']))
                AND erstellt_von = openexclusa.current_user_id() AND status = 'offen'
                AND bearbeitet_von IS NULL AND antwort = '' AND konto_id = '');
GRANT SELECT ON openexclusa.ad_antraege TO openexclusa_app;
GRANT INSERT (tenant_id, art, daten, erstellt_von) ON openexclusa.ad_antraege TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_antraege_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'antrag.gestellt',
            jsonb_build_object('antrag', NEW.id, 'nummer', NEW.nummer, 'art', NEW.art));
    ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'antrag.' || NEW.status,
            jsonb_build_object('antrag', NEW.id, 'nummer', NEW.nummer, 'art', NEW.art, 'konto', NEW.konto_id, 'antwort', NEW.antwort));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antraege_audit() FROM PUBLIC;
CREATE TRIGGER ad_antraege_audit AFTER INSERT OR UPDATE ON openexclusa.ad_antraege
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_antraege_audit();

-- Entscheiden: nur Verwalter und Admins, nur offene Anträge.
CREATE FUNCTION openexclusa.ad_antrag_entscheiden(p_id uuid, p_status text, p_antwort text, p_konto text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    t uuid;
BEGIN
    SELECT tenant_id INTO t FROM openexclusa.ad_antraege WHERE id = p_id AND status = 'offen' FOR UPDATE;
    IF t IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF coalesce(openexclusa.ad_rolle(t), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_status NOT IN ('erledigt', 'abgelehnt') THEN
        RAISE EXCEPTION 'ungültiger Status' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_antraege
       SET status = p_status, antwort = coalesce(p_antwort, ''), konto_id = coalesce(p_konto, ''),
           bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
     WHERE id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_entscheiden(uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_entscheiden(uuid, text, text, text) TO openexclusa_app;

-- Zurückziehen: nur der eigene, offene Antrag.
CREATE FUNCTION openexclusa.ad_antrag_zurueckziehen(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_antraege
       SET status = 'zurueckgezogen', bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
     WHERE id = p_id AND status = 'offen' AND erstellt_von = openexclusa.current_user_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_zurueckziehen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_zurueckziehen(uuid) TO openexclusa_app;

-- Namen der Beteiligten zu einem Antrag (Antragsteller sehen fremde Konten
-- von OpenExclusa sonst nicht).
CREATE FUNCTION openexclusa.ad_antrag_namen(p_tenant uuid)
    RETURNS TABLE(id uuid, von text, von_mail text, bearbeiter text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.id, coalesce(u.display_name, ''), coalesce(u.email, ''), coalesce(b.display_name, '')
      FROM openexclusa.ad_antraege a
      LEFT JOIN openexclusa.users u ON u.id = a.erstellt_von
      LEFT JOIN openexclusa.users b ON b.id = a.bearbeitet_von
     WHERE a.tenant_id = p_tenant
       AND (p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
            OR a.erstellt_von = openexclusa.current_user_id())
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_namen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_namen(uuid) TO openexclusa_app;

-- Wie im Fundament: Row-Level Security gilt für die Anwendung, nicht für den
-- Eigentümer, damit Funktionen mit SECURITY DEFINER (Verlauf, Namen,
-- Entscheiden) die Tabellen lesen können. 0002 und 0004 hatten FORCE gesetzt.
ALTER TABLE openexclusa.ad_freigaben NO FORCE ROW LEVEL SECURITY;
ALTER TABLE openexclusa.ad_vorlagen NO FORCE ROW LEVEL SECURITY;
