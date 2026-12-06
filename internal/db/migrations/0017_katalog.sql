-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Wählbare Berechtigungen je Einheit: ein Katalog, den Admins pflegen (je
-- Eintrag eine AD-Gruppe), und Funktionspostfächer mit Einheit. Vorgesetzte
-- sehen daraus nur, was zu den Einheiten gehört, die sie heute leiten; sie
-- lesen nie im AD.

CREATE TABLE openexclusa.ad_katalog (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    art text NOT NULL,
    name text NOT NULL,
    beschreibung text DEFAULT '' NOT NULL,
    gruppe_guid bytea NOT NULL,
    gruppe_dn text NOT NULL,
    einheit_guid bytea NOT NULL,
    einheit_dn text NOT NULL,
    aktiv boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_katalog_art_check CHECK (art IN ('laufwerk', 'programm', 'verteiler', 'sonstiges')),
    CONSTRAINT ad_katalog_name_check CHECK (char_length(btrim(name)) BETWEEN 1 AND 100 AND name !~ '[[:cntrl:]]'
        AND char_length(beschreibung) <= 300 AND beschreibung !~ '[[:cntrl:]]'),
    CONSTRAINT ad_katalog_guid_check CHECK (octet_length(gruppe_guid) = 16 AND octet_length(einheit_guid) = 16
        AND char_length(gruppe_dn) BETWEEN 3 AND 1000 AND char_length(einheit_dn) BETWEEN 3 AND 1000
        AND gruppe_dn !~ '[[:cntrl:]]' AND einheit_dn !~ '[[:cntrl:]]'),
    CONSTRAINT ad_katalog_einmal UNIQUE (tenant_id, einheit_guid, gruppe_guid)
);
CREATE INDEX ad_katalog_tenant ON openexclusa.ad_katalog (tenant_id);
ALTER TABLE openexclusa.ad_katalog ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_katalog_select ON openexclusa.ad_katalog FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
CREATE POLICY ad_katalog_insert ON openexclusa.ad_katalog FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND directory_id IN (SELECT d.id FROM openexclusa.directories d WHERE d.tenant_id = ad_katalog.tenant_id AND d.ad_verwaltung));
CREATE POLICY ad_katalog_update ON openexclusa.ad_katalog FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_katalog_delete ON openexclusa.ad_katalog FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_katalog TO openexclusa_app;
GRANT UPDATE (art, name, beschreibung, aktiv, updated_at) ON openexclusa.ad_katalog TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_katalog_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.ad_katalog := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
BEGIN
    PERFORM openexclusa.audit_write(r.tenant_id,
        CASE TG_OP WHEN 'INSERT' THEN 'ad.katalog.angelegt' WHEN 'DELETE' THEN 'ad.katalog.entfernt' ELSE 'ad.katalog.geaendert' END,
        jsonb_build_object('eintrag', r.id, 'name', r.name, 'art', r.art, 'gruppe', r.gruppe_dn, 'einheit', r.einheit_dn, 'aktiv', r.aktiv));
    RETURN r;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_katalog_audit() FROM PUBLIC;
CREATE TRIGGER ad_katalog_audit_change AFTER INSERT OR UPDATE ON openexclusa.ad_katalog
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_katalog_audit();
CREATE TRIGGER ad_katalog_audit_delete BEFORE DELETE ON openexclusa.ad_katalog
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_katalog_audit();
ALTER TABLE openexclusa.ad_katalog NO FORCE ROW LEVEL SECURITY;

-- Funktionspostfächer bekommen eine Einheit (leer: keiner Einheit zugeordnet,
-- dann nur für die IT wählbar).
ALTER TABLE openexclusa.ad_postfaecher ADD COLUMN einheit_guid bytea, ADD COLUMN einheit_dn text DEFAULT '' NOT NULL;
ALTER TABLE openexclusa.ad_postfaecher ADD CONSTRAINT ad_postfaecher_einheit_check
    CHECK ((einheit_guid IS NULL AND einheit_dn = '') OR (octet_length(einheit_guid) = 16 AND char_length(einheit_dn) BETWEEN 3 AND 1000
           AND einheit_dn !~ '[[:cntrl:]]'));
GRANT UPDATE (einheit_guid, einheit_dn) ON openexclusa.ad_postfaecher TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_postfaecher_einheit_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NEW.einheit_dn IS DISTINCT FROM OLD.einheit_dn THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.postfach.geaendert',
            jsonb_build_object('postfach', NEW.id, 'adresse', NEW.adresse, 'einheit', NEW.einheit_dn));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_postfaecher_einheit_audit() FROM PUBLIC;
CREATE TRIGGER ad_postfaecher_einheit_audit AFTER UPDATE ON openexclusa.ad_postfaecher
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_postfaecher_einheit_audit();

-- Angebot für einen Antrag: Katalogeinträge und Postfächer, deren Einheit
-- unter einer Einheit liegt, die die aufrufende Person heute leitet (oder
-- gleich ist). Für die von der IT benannte Person und für die IT selbst gilt
-- die zuständige Ebene des Antrags. Einzige Quelle für Formular und Prüfung.
CREATE FUNCTION openexclusa.ad_angebot(p_antrag uuid)
    RETURNS TABLE(id uuid, herkunft text, art text, name text, beschreibung text, einheit_dn text, gruppe_guid bytea, gruppe_dn text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege;
    basen text[];
BEGIN
    SELECT * INTO a FROM openexclusa.ad_antraege x WHERE x.id = p_antrag;
    IF a.id IS NULL OR a.mitteilung_id IS NULL THEN
        RETURN;
    END IF;
    IF openexclusa.ad_ist_it(a.tenant_id) OR a.zustaendig_user = openexclusa.current_user_id() THEN
        basen := ARRAY[a.zustaendig_ou_dn];
    ELSIF openexclusa.ad_antrag_handelnd(a) THEN
        SELECT coalesce(array_agg(l.dn), '{}') INTO basen FROM openexclusa.ad_leitungen l
         WHERE l.tenant_id = a.tenant_id AND l.user_id = openexclusa.current_user_id()
           AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute())
           AND (l.gueltig_ab <= openexclusa.heute()
                OR (openexclusa.dn_norm(l.dn) = openexclusa.dn_norm(a.zustaendig_ou_dn) AND a.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$'
                    AND l.gueltig_ab <= (a.daten->>'beginn')::date));
    ELSE
        RETURN;
    END IF;
    RETURN QUERY
        SELECT k.id, 'katalog'::text, k.art, k.name, k.beschreibung, k.einheit_dn, k.gruppe_guid, k.gruppe_dn
          FROM openexclusa.ad_katalog k
         WHERE k.tenant_id = a.tenant_id AND k.aktiv AND EXISTS (SELECT 1 FROM unnest(basen) b WHERE b <> '' AND openexclusa.dn_unter(k.einheit_dn, b))
        UNION ALL
        SELECT p.id, 'postfach'::text, 'postfach'::text, p.name, p.adresse, p.einheit_dn, p.gruppe_guid, p.gruppe_dn
          FROM openexclusa.ad_postfaecher p
         WHERE p.tenant_id = a.tenant_id AND p.einheit_dn <> '' AND EXISTS (SELECT 1 FROM unnest(basen) b WHERE b <> '' AND openexclusa.dn_unter(p.einheit_dn, b))
        ORDER BY 3, 4;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_angebot(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_angebot(uuid) TO openexclusa_app;

-- Einheiten für die Maske von HR: auch die mit Katalog.
CREATE OR REPLACE FUNCTION openexclusa.ad_mitteilung_einheiten(p_tenant uuid)
    RETURNS TABLE(directory_id uuid, ou_guid bytea, dn text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT ON (x.ou_guid) x.directory_id, x.ou_guid, x.dn FROM (
        SELECT l.directory_id, l.ou_guid, l.dn FROM openexclusa.ad_leitungen l WHERE l.tenant_id = p_tenant
        UNION ALL SELECT v.directory_id, v.ou_guid, v.dn FROM openexclusa.ad_vorlagen v WHERE v.tenant_id = p_tenant AND v.aktiv
        UNION ALL SELECT f.directory_id, f.object_guid, f.dn FROM openexclusa.ad_freigaben f WHERE f.tenant_id = p_tenant AND f.modus = 'schreiben'
        UNION ALL SELECT k.directory_id, k.einheit_guid, k.einheit_dn FROM openexclusa.ad_katalog k WHERE k.tenant_id = p_tenant
    ) x
     WHERE openexclusa.ad_mitteilung_rolle(p_tenant) IS NOT NULL
     ORDER BY x.ou_guid, x.dn
$$;
