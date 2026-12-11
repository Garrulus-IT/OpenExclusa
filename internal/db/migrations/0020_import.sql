-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Import (0.12.0): Eintrittsmeldungen aus einer Datei, Kennungen für
-- Einheiten, Weiterleiten an eine Person aus „Zu klären“. Ergänzt nur;
-- Mitteilungen und Anträge von vorher bleiben, wie sie sind.

-- ---------------------------------------------------------------------------
-- Ein Eingang: Die Zeile einer Datei wird über dieselbe Funktion zur
-- Mitteilung wie eine Eingabe in der Maske, mit derselben Dublettenprüfung,
-- derselben Zuordnung und derselben Einstellung „IT prüft jede Mitteilung“.
-- Neu ist nur die Quelle 'import'; ihr Vermerk (Datei und Zeile) kommt vom
-- Server und bleibt deshalb für jede Rolle stehen.
CREATE OR REPLACE FUNCTION openexclusa.ad_mitteilung_anlegen(p_tenant uuid, p_quelle text, p_vermerk text, p_daten jsonb,
        p_directory uuid, p_ou_guid bytea, p_ou_dn text)
    RETURNS TABLE(id uuid, nummer bigint, status text, antrag_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r text := openexclusa.ad_mitteilung_rolle(p_tenant);
    neu openexclusa.ad_mitteilungen;
    a uuid;
BEGIN
    IF r IS NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_quelle NOT IN ('maske', 'import') THEN
        RAISE EXCEPTION 'ungültige Quelle' USING ERRCODE = '22023';
    END IF;
    IF p_directory IS NOT NULL AND NOT EXISTS (SELECT 1 FROM openexclusa.directories d WHERE d.id = p_directory AND d.tenant_id = p_tenant) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    INSERT INTO openexclusa.ad_mitteilungen AS t (tenant_id, quelle, quelle_vermerk, daten, directory_id, ou_guid, ou_dn, erstellt_von)
    VALUES (p_tenant, p_quelle, CASE WHEN r = 'it' OR p_quelle = 'import' THEN coalesce(p_vermerk, '') ELSE '' END, p_daten, p_directory,
            p_ou_guid, coalesce(p_ou_dn, ''), openexclusa.current_user_id())
    RETURNING t.* INTO neu;
    a := openexclusa.ad_mitteilung_verarbeiten(neu.id, true,
        r = 'personal' AND (openexclusa.ad_mitteilung_einstellung(p_tenant)).pruefung_durch_it);
    RETURN QUERY SELECT m.id, m.nummer, m.status, a FROM openexclusa.ad_mitteilungen m WHERE m.id = neu.id;
END
$$;

-- Vorschau: Was würde mit diesen Angaben geschehen? Dieselben Fragen in
-- derselben Reihenfolge wie ad_mitteilung_verarbeiten, ohne etwas zu
-- schreiben. Ergebnis: '' (geht an die Leitung) oder der Grund für „Zu
-- klären“. Maßgeblich bleibt, was beim Anlegen geschieht.
CREATE FUNCTION openexclusa.ad_mitteilung_vorab(p_tenant uuid, p_daten jsonb, p_ou_dn text) RETURNS text
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r text := openexclusa.ad_mitteilung_rolle(p_tenant);
    beginn date := CASE WHEN p_daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' THEN (p_daten->>'beginn')::date END;
    schluessel text := openexclusa.name_schluessel(p_daten->>'vorname') || '|' || openexclusa.name_schluessel(p_daten->>'nachname');
BEGIN
    IF r IS NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (SELECT 1 FROM openexclusa.ad_mitteilungen x
                WHERE x.tenant_id = p_tenant AND x.status IN ('zu_klaeren', 'zugeordnet') AND x.anonymisiert_am IS NULL
                  AND ((coalesce(p_daten->>'personalnummer', '') <> '' AND x.daten->>'personalnummer' = p_daten->>'personalnummer')
                       OR (openexclusa.name_schluessel(x.daten->>'vorname') || '|' || openexclusa.name_schluessel(x.daten->>'nachname') = schluessel
                           AND x.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' AND beginn IS NOT NULL
                           AND abs((x.daten->>'beginn')::date - beginn) <= 31)))
       OR EXISTS (SELECT 1 FROM openexclusa.ad_antraege a
                   WHERE a.tenant_id = p_tenant AND a.art = 'eintritt' AND a.status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen')
                     AND openexclusa.name_schluessel(a.daten->>'vorname') || '|' || openexclusa.name_schluessel(a.daten->>'nachname') = schluessel
                     AND a.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' AND beginn IS NOT NULL
                     AND abs((a.daten->>'beginn')::date - beginn) <= 31) THEN
        RETURN 'dublette';
    END IF;
    IF r = 'personal' AND (openexclusa.ad_mitteilung_einstellung(p_tenant)).pruefung_durch_it THEN
        RETURN 'pruefung';
    END IF;
    IF coalesce(p_ou_dn, '') = '' THEN
        RETURN 'einheit_unbekannt';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM openexclusa.ad_leitung_ebene(p_tenant, p_ou_dn, beginn)) THEN
        RETURN 'keine_leitung';
    END IF;
    RETURN '';
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_vorab(uuid, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_vorab(uuid, jsonb, text) TO openexclusa_app;

-- ---------------------------------------------------------------------------
-- Kennungen für Einheiten: was HR in seinen Listen für eine Einheit schreibt
-- (etwa „40“ oder eine Kostenstelle) → Einheit im Verzeichnis. Der Eintrag
-- hängt an der objectGUID, der DN ist ein Merkzettel. Admins und Verwalter
-- pflegen die Liste; HR darf sie lesen (es sieht die Einheiten ohnehin).
CREATE TABLE openexclusa.ad_einheit_kennungen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    kennung text NOT NULL,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    ou_guid bytea NOT NULL,
    ou_dn text NOT NULL,
    erstellt_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_einheit_kennungen_kennung_check CHECK (char_length(kennung) BETWEEN 1 AND 64 AND kennung !~ '[[:cntrl:]]'
        AND kennung = btrim(kennung)),
    CONSTRAINT ad_einheit_kennungen_ou_check CHECK (octet_length(ou_guid) = 16 AND char_length(ou_dn) BETWEEN 1 AND 1000
        AND ou_dn !~ '[[:cntrl:]]')
);
CREATE UNIQUE INDEX ad_einheit_kennungen_einmal ON openexclusa.ad_einheit_kennungen (tenant_id, lower(kennung));

ALTER TABLE openexclusa.ad_einheit_kennungen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_einheit_kennungen_select ON openexclusa.ad_einheit_kennungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'personal'])));
CREATE POLICY ad_einheit_kennungen_insert ON openexclusa.ad_einheit_kennungen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
                AND erstellt_von = openexclusa.current_user_id());
CREATE POLICY ad_einheit_kennungen_delete ON openexclusa.ad_einheit_kennungen FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
GRANT SELECT, DELETE ON openexclusa.ad_einheit_kennungen TO openexclusa_app;
GRANT INSERT (tenant_id, kennung, directory_id, ou_guid, ou_dn, erstellt_von) ON openexclusa.ad_einheit_kennungen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_einheit_kennungen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- Die Anbindung muss dem Mandanten gehören (Verwalter lesen die
        -- Tabelle der Anbindungen nicht, deshalb hier und nicht in der Richtlinie).
        IF NOT EXISTS (SELECT 1 FROM openexclusa.directories d WHERE d.id = NEW.directory_id AND d.tenant_id = NEW.tenant_id) THEN
            RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
        END IF;
        IF (SELECT count(*) FROM openexclusa.ad_einheit_kennungen WHERE tenant_id = NEW.tenant_id) > 2000 THEN
            RAISE EXCEPTION 'Höchstens 2000 Kennungen je Mandant.' USING ERRCODE = '23514';
        END IF;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'mitteilung.kennung.eingetragen',
            jsonb_build_object('kennung', NEW.kennung, 'einheit', NEW.ou_dn));
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.id = OLD.tenant_id) THEN
        PERFORM openexclusa.audit_write(OLD.tenant_id, 'mitteilung.kennung.entfernt',
            jsonb_build_object('kennung', OLD.kennung, 'einheit', OLD.ou_dn));
    END IF;
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_einheit_kennungen_audit() FROM PUBLIC;
CREATE TRIGGER ad_einheit_kennungen_audit AFTER INSERT OR DELETE ON openexclusa.ad_einheit_kennungen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_einheit_kennungen_audit();

-- ---------------------------------------------------------------------------
-- Importe: je Datei nur Prüfsumme, bereinigter Name, Zeitpunkt, Person und
-- Zahlen, nie der Inhalt. Die letzten 50 je Mandant bleiben, damit dieselbe
-- Datei beim zweiten Mal auffällt. Die zuletzt benutzte Spaltenzuordnung
-- merkt sich der Mandant in ad_import_zuordnung.
CREATE TABLE openexclusa.ad_importe (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    sha256 bytea NOT NULL,
    datei text DEFAULT '' NOT NULL,
    angelegt integer NOT NULL,
    zu_klaeren integer NOT NULL,
    fehler integer NOT NULL,
    nicht_gewaehlt integer NOT NULL,
    erstellt_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_importe_check CHECK (octet_length(sha256) = 32 AND char_length(datei) <= 100 AND datei !~ '[[:cntrl:]]'
        AND angelegt >= 0 AND zu_klaeren >= 0 AND fehler >= 0 AND nicht_gewaehlt >= 0)
);
CREATE INDEX ad_importe_tenant ON openexclusa.ad_importe (tenant_id, erstellt_am);
ALTER TABLE openexclusa.ad_importe ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_importe_select ON openexclusa.ad_importe FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'personal'])));
GRANT SELECT ON openexclusa.ad_importe TO openexclusa_app;

CREATE TABLE openexclusa.ad_import_zuordnung (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    zuordnung jsonb NOT NULL,
    geaendert_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    geaendert_am timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_import_zuordnung_check CHECK (jsonb_typeof(zuordnung) = 'object' AND octet_length(zuordnung::text) <= 8192)
);
ALTER TABLE openexclusa.ad_import_zuordnung ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_import_zuordnung_select ON openexclusa.ad_import_zuordnung FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'personal'])));
GRANT SELECT ON openexclusa.ad_import_zuordnung TO openexclusa_app;

-- Abschluss eines Imports: Audit-Eintrag, Prüfsumme merken, Zuordnung merken.
-- Aufrufen darf, wer Mitteilungen erfassen darf.
CREATE FUNCTION openexclusa.ad_import_abschliessen(p_tenant uuid, p_sha256 bytea, p_datei text, p_angelegt integer, p_zu_klaeren integer,
        p_fehler integer, p_nicht_gewaehlt integer, p_zuordnung jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF openexclusa.ad_mitteilung_rolle(p_tenant) IS NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    INSERT INTO openexclusa.ad_importe (tenant_id, sha256, datei, angelegt, zu_klaeren, fehler, nicht_gewaehlt, erstellt_von)
    VALUES (p_tenant, p_sha256, coalesce(p_datei, ''), p_angelegt, p_zu_klaeren, p_fehler, p_nicht_gewaehlt, openexclusa.current_user_id());
    DELETE FROM openexclusa.ad_importe i
     WHERE i.tenant_id = p_tenant
       AND i.id NOT IN (SELECT x.id FROM openexclusa.ad_importe x WHERE x.tenant_id = p_tenant ORDER BY x.erstellt_am DESC, x.id LIMIT 50);
    IF p_zuordnung IS NOT NULL THEN
        INSERT INTO openexclusa.ad_import_zuordnung (tenant_id, zuordnung, geaendert_von)
        VALUES (p_tenant, p_zuordnung, openexclusa.current_user_id())
        ON CONFLICT (tenant_id) DO UPDATE SET zuordnung = EXCLUDED.zuordnung, geaendert_von = EXCLUDED.geaendert_von, geaendert_am = now();
    END IF;
    PERFORM openexclusa.audit_write(p_tenant, 'mitteilung.import',
        jsonb_build_object('datei', coalesce(p_datei, ''), 'sha256', encode(p_sha256, 'hex'), 'angelegt', p_angelegt,
                           'zu_klaeren', p_zu_klaeren, 'fehler', p_fehler, 'nicht_gewaehlt', p_nicht_gewaehlt));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_import_abschliessen(uuid, bytea, text, integer, integer, integer, integer, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_import_abschliessen(uuid, bytea, text, integer, integer, integer, integer, jsonb) TO openexclusa_app;

-- ---------------------------------------------------------------------------
-- „Zu klären“ an eine Person: Hat die Einheit keine Leitung, kann die IT die
-- Mitteilung einer Person mit Rolle im Mandanten geben. Die Einheit muss
-- feststehen (aus ihr kommt das Angebot im Formular); die Person bekommt
-- dadurch kein Recht außer an diesem einen Vorgang.
CREATE FUNCTION openexclusa.ad_mitteilung_an_person(p_id uuid, p_person uuid, p_grund text)
    RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    m openexclusa.ad_mitteilungen;
    neu uuid;
BEGIN
    SELECT * INTO m FROM openexclusa.ad_mitteilungen WHERE id = p_id AND status = 'zu_klaeren' FOR UPDATE;
    IF NOT FOUND OR openexclusa.ad_mitteilung_rolle(m.tenant_id) IS DISTINCT FROM 'it' THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF m.klaerung = 'dublette' THEN
        RAISE EXCEPTION 'Bitte zuerst klären, ob es dieselbe Person ist.' USING ERRCODE = '22023';
    END IF;
    IF m.ou_dn = '' OR m.ou_guid IS NULL THEN
        RAISE EXCEPTION 'Bitte zuerst die Einheit wählen.' USING ERRCODE = '22023';
    END IF;
    IF char_length(btrim(coalesce(p_grund, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    IF p_person IS NULL OR NOT openexclusa.person_in_tenant(p_person, m.tenant_id) THEN
        RAISE EXCEPTION 'Die Person hat keine Rolle in diesem Mandanten.' USING ERRCODE = '22023';
    END IF;
    INSERT INTO openexclusa.ad_antraege (tenant_id, art, status, daten, erstellt_von, mitteilung_id, directory_id, ou_guid, ou_dn,
            zustaendig_ou_guid, zustaendig_ou_dn, zustaendig_user, faellig_am)
    VALUES (m.tenant_id, 'eintritt', 'bei_leitung',
            jsonb_strip_nulls(jsonb_build_object('vorname', m.daten->>'vorname', 'nachname', m.daten->>'nachname',
                'beginn', m.daten->>'beginn', 'befristet_bis', nullif(m.daten->>'befristet_bis', ''), 'titel', nullif(m.daten->>'titel', ''),
                'ou_id', openexclusa.guid_text(m.ou_guid), 'ou', m.ou_dn)),
            openexclusa.current_user_id(), m.id, m.directory_id, m.ou_guid, m.ou_dn,
            m.ou_guid, m.ou_dn, p_person, openexclusa.ad_frist(m.tenant_id, m.daten->>'beginn'))
    RETURNING id INTO neu;
    UPDATE openexclusa.ad_mitteilungen SET status = 'zugeordnet', klaerung = '', klaerung_text = '', dublette_von = NULL,
           bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now() WHERE id = m.id;
    PERFORM openexclusa.ad_verlauf_schreiben(m.tenant_id, neu, m.id, 'weitergeleitet', p_grund, 'alle');
    PERFORM openexclusa.audit_write(m.tenant_id, 'antrag.weitergeleitet',
        jsonb_build_object('antrag', neu, 'mitteilung', m.id, 'person', p_person, 'durch', 'it'));
    RETURN neu;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_an_person(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_an_person(uuid, uuid, text) TO openexclusa_app;

-- Personen, an die die IT weiterleiten kann: Konten mit Rolle im Mandanten
-- (oder darüber), nicht gesperrt. Nur für Verwalter und Admins, nur Name,
-- Mail und Rolle, höchstens 20 Treffer.
CREATE FUNCTION openexclusa.ad_personen_suche(p_tenant uuid, p_text text)
    RETURNS TABLE(id uuid, name text, email text, rolle text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    q text := lower(btrim(coalesce(p_text, '')));
BEGIN
    IF NOT openexclusa.ad_ist_it(p_tenant) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF char_length(q) < 2 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT u.id, u.display_name, u.email::text,
           (SELECT string_agg(DISTINCT r.role, ', ' ORDER BY r.role)
              FROM openexclusa.role_assignments r JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id
             WHERE r.user_id = u.id AND c.descendant = p_tenant)
      FROM openexclusa.users u
     WHERE NOT u.disabled AND openexclusa.person_in_tenant(u.id, p_tenant)
       AND (position(q IN lower(u.display_name)) > 0 OR position(q IN lower(u.email::text)) > 0)
     ORDER BY u.display_name, u.email LIMIT 20;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_personen_suche(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_personen_suche(uuid, text) TO openexclusa_app;
