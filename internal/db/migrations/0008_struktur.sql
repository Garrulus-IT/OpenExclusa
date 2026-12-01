-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Organisation mit Stichtag: Vorlagen bekommen „gültig ab“ (mehrere Stände je
-- OU) und können geerbte Gruppen abwählen; wirksam ist zu einem Tag je OU der
-- neueste Stand bis zu diesem Tag, zusammengeführt von oben nach unten.
-- Leitungen je Einheit: wer für welche OU Anträge stellen darf, mit Zeitraum.

ALTER TABLE openexclusa.ad_vorlagen ADD COLUMN gueltig_ab date DEFAULT DATE '1970-01-01' NOT NULL;
ALTER TABLE openexclusa.ad_vorlagen ADD COLUMN gruppen_ohne bytea[] DEFAULT '{}' NOT NULL;
ALTER TABLE openexclusa.ad_vorlagen ADD CONSTRAINT ad_vorlagen_ohne_check CHECK (cardinality(gruppen_ohne) <= 50);
ALTER TABLE openexclusa.ad_vorlagen DROP CONSTRAINT ad_vorlagen_einmal;
ALTER TABLE openexclusa.ad_vorlagen ADD CONSTRAINT ad_vorlagen_einmal UNIQUE (directory_id, ou_guid, gueltig_ab);
GRANT UPDATE (gruppen_ohne) ON openexclusa.ad_vorlagen TO openexclusa_app;

CREATE OR REPLACE FUNCTION openexclusa.ad_vorlagen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.vorlage.entfernt',
            jsonb_build_object('vorlage', OLD.id, 'ou', OLD.dn, 'gueltig_ab', OLD.gueltig_ab));
        RETURN OLD;
    END IF;
    PERFORM openexclusa.audit_write(NEW.tenant_id, CASE TG_OP WHEN 'INSERT' THEN 'ad.vorlage.angelegt' ELSE 'ad.vorlage.geaendert' END,
        jsonb_build_object('vorlage', NEW.id, 'ou', NEW.dn, 'gueltig_ab', NEW.gueltig_ab, 'gruppen', cardinality(NEW.gruppen),
                           'gruppen_ohne', cardinality(NEW.gruppen_ohne), 'abteilung', NEW.abteilung,
                           'titel', NEW.titel, 'aktiv', NEW.aktiv, 'wechseln', NEW.wechseln));
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.person_in_tenant(p_user uuid, p_tenant uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT EXISTS (SELECT 1 FROM openexclusa.role_assignments r
                     JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
                     JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id
                    WHERE r.user_id = p_user AND c.descendant = p_tenant)
$$;
REVOKE ALL ON FUNCTION openexclusa.person_in_tenant(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.person_in_tenant(uuid, uuid) TO openexclusa_app;

CREATE TABLE openexclusa.ad_leitungen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    ou_guid bytea NOT NULL,
    dn text NOT NULL,
    user_id uuid NOT NULL REFERENCES openexclusa.users (id) ON DELETE CASCADE,
    gueltig_ab date DEFAULT DATE '1970-01-01' NOT NULL,
    gueltig_bis date,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_leitungen_guid_check CHECK (octet_length(ou_guid) = 16),
    CONSTRAINT ad_leitungen_dn_check CHECK (char_length(dn) BETWEEN 3 AND 1000 AND dn !~ '[[:cntrl:]]'),
    CONSTRAINT ad_leitungen_zeit_check CHECK (gueltig_bis IS NULL OR gueltig_bis >= gueltig_ab),
    CONSTRAINT ad_leitungen_einmal UNIQUE (directory_id, ou_guid, user_id, gueltig_ab)
);
CREATE INDEX ad_leitungen_tenant ON openexclusa.ad_leitungen (tenant_id);
CREATE INDEX ad_leitungen_user ON openexclusa.ad_leitungen (user_id);

ALTER TABLE openexclusa.ad_leitungen ENABLE ROW LEVEL SECURITY;
-- Admins und Verwalter sehen alle Leitungen des Mandanten, jede Person ihre
-- eigenen.
CREATE POLICY ad_leitungen_select ON openexclusa.ad_leitungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR (user_id = openexclusa.current_user_id() AND tenant_id IN (SELECT openexclusa.visible_tenants())));
-- Die Person muss im Mandanten (oder darüber) eine Rolle haben: keine
-- Leitung für Fremde.
CREATE POLICY ad_leitungen_insert ON openexclusa.ad_leitungen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND directory_id IN (SELECT d.id FROM openexclusa.directories d WHERE d.tenant_id = ad_leitungen.tenant_id AND d.ad_verwaltung)
                AND openexclusa.person_in_tenant(user_id, tenant_id));
CREATE POLICY ad_leitungen_update ON openexclusa.ad_leitungen FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_leitungen_delete ON openexclusa.ad_leitungen FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_leitungen TO openexclusa_app;
GRANT UPDATE (gueltig_bis) ON openexclusa.ad_leitungen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_leitungen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.ad_leitungen := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
BEGIN
    PERFORM openexclusa.audit_write(r.tenant_id,
        CASE TG_OP WHEN 'INSERT' THEN 'ad.leitung.angelegt' WHEN 'DELETE' THEN 'ad.leitung.entfernt' ELSE 'ad.leitung.geaendert' END,
        jsonb_build_object('leitung', r.id, 'ou', r.dn, 'person', r.user_id, 'gueltig_ab', r.gueltig_ab, 'gueltig_bis', r.gueltig_bis));
    RETURN r;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_leitungen_audit() FROM PUBLIC;
CREATE TRIGGER ad_leitungen_audit_change AFTER INSERT OR UPDATE ON openexclusa.ad_leitungen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_leitungen_audit();
CREATE TRIGGER ad_leitungen_audit_delete BEFORE DELETE ON openexclusa.ad_leitungen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_leitungen_audit();

-- Namen der Personen mit Rolle im Mandanten (für die Auswahl einer Leitung
-- durch Admins und für die Anzeige).
CREATE FUNCTION openexclusa.ad_personen(p_tenant uuid) RETURNS TABLE(user_id uuid, name text, email text, rolle text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT ON (u.id) u.id, u.display_name, u.email, r.role
      FROM openexclusa.role_assignments r
      JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
      JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id AND c.descendant = p_tenant
     WHERE p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
     ORDER BY u.id, c.depth
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_personen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_personen(uuid) TO openexclusa_app;

-- Ob der Mandant überhaupt Leitungen hat (dann dürfen Antragsteller nur für
-- ihre Einheiten Anträge stellen).
CREATE FUNCTION openexclusa.ad_leitungen_vorhanden(p_tenant uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT p_tenant IN (SELECT openexclusa.visible_tenants())
       AND EXISTS (SELECT 1 FROM openexclusa.ad_leitungen WHERE tenant_id = p_tenant)
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_leitungen_vorhanden(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_leitungen_vorhanden(uuid) TO openexclusa_app;
