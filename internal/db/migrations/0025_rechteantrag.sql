-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Berechtigungsantrag für Bestandskonten über den Katalog (Etappe Helpdesk,
-- A9). Eine Leitung (oder die IT) beantragt für ein vorhandenes Konto einen
-- Eintrag des Katalogs. Hat die Gruppe Besitzer, stimmt zuerst einer von ihnen
-- zu; dann entscheidet die IT und führt mit ihren eigenen Rechten aus. Niemand
-- bekommt dadurch mehr, als ein Verwalter darf.

CREATE TABLE openexclusa.ad_rechteantraege (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    nummer bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    katalog_id uuid REFERENCES openexclusa.ad_katalog (id) ON DELETE SET NULL,
    katalog_name text NOT NULL,
    gruppe_guid bytea NOT NULL,
    gruppe_dn text NOT NULL,
    konto_guid bytea NOT NULL,
    konto_dn text NOT NULL,
    konto_name text NOT NULL,
    anmeldename text NOT NULL,
    grund text DEFAULT '' NOT NULL,
    status text NOT NULL,
    beantragt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    beantragt_am timestamp with time zone DEFAULT now() NOT NULL,
    besitzer_von uuid REFERENCES openexclusa.users (id),
    besitzer_am timestamp with time zone,
    besitzer_text text DEFAULT '' NOT NULL,
    entschieden_von uuid REFERENCES openexclusa.users (id),
    entschieden_am timestamp with time zone,
    antwort text DEFAULT '' NOT NULL,
    fehler text DEFAULT '' NOT NULL,
    CONSTRAINT ad_rechteantraege_guid_check CHECK (octet_length(gruppe_guid) = 16 AND octet_length(konto_guid) = 16),
    CONSTRAINT ad_rechteantraege_text_check CHECK (char_length(gruppe_dn) BETWEEN 3 AND 1000 AND char_length(konto_dn) BETWEEN 3 AND 1000
        AND char_length(konto_name) <= 300 AND char_length(anmeldename) <= 256 AND char_length(katalog_name) <= 100
        AND char_length(grund) <= 500 AND char_length(besitzer_text) <= 500 AND char_length(antwort) <= 500 AND char_length(fehler) <= 500
        AND konto_name !~ '[[:cntrl:]]' AND anmeldename !~ '[[:cntrl:]]' AND grund !~ '[[:cntrl:]]'
        AND besitzer_text !~ '[[:cntrl:]]' AND antwort !~ '[[:cntrl:]]'),
    -- besitzer: wartet auf einen Besitzer der Gruppe; offen: bei der IT;
    -- genehmigt: die IT führt eben aus.
    CONSTRAINT ad_rechteantraege_status_check CHECK (status IN ('besitzer', 'offen', 'genehmigt', 'erledigt', 'fehler', 'abgelehnt', 'zurueckgezogen'))
);
-- Je Konto und Gruppe höchstens ein laufender Antrag.
CREATE UNIQUE INDEX ad_rechteantraege_laufend ON openexclusa.ad_rechteantraege (directory_id, konto_guid, gruppe_guid)
    WHERE status IN ('besitzer', 'offen', 'genehmigt');
CREATE INDEX ad_rechteantraege_tenant ON openexclusa.ad_rechteantraege (tenant_id, status, beantragt_am);
CREATE INDEX ad_rechteantraege_von ON openexclusa.ad_rechteantraege (beantragt_von, beantragt_am);

-- Besitzer der Gruppe des Antrags? Ohne Zeilensicherheit gelesen.
CREATE FUNCTION openexclusa.ad_rechteantrag_besitzer_von(p_directory uuid, p_gruppe bytea) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                    WHERE b.directory_id = p_directory AND b.gruppe_guid = p_gruppe AND b.user_id = openexclusa.current_user_id());
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantrag_besitzer_von(uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantrag_besitzer_von(uuid, bytea) TO openexclusa_app;

ALTER TABLE openexclusa.ad_rechteantraege ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_rechteantraege_select ON openexclusa.ad_rechteantraege FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR beantragt_von = openexclusa.current_user_id()
           OR openexclusa.ad_rechteantrag_besitzer_von(directory_id, gruppe_guid));
GRANT SELECT ON openexclusa.ad_rechteantraege TO openexclusa_app;
-- Schreiben nur über die Funktionen unten.

CREATE FUNCTION openexclusa.ad_rechteantraege_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.rechteantrag.' || CASE WHEN TG_OP = 'INSERT' THEN 'gestellt' ELSE NEW.status END,
            jsonb_build_object('antrag', NEW.id, 'nummer', NEW.nummer, 'status', NEW.status, 'katalog', NEW.katalog_name,
                               'gruppe', NEW.gruppe_dn, 'konto', NEW.konto_dn, 'anmeldename', NEW.anmeldename, 'grund', NEW.grund,
                               'besitzer_text', NEW.besitzer_text, 'antwort', NEW.antwort, 'fehler', NEW.fehler));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantraege_audit() FROM PUBLIC;
CREATE TRIGGER ad_rechteantraege_audit AFTER INSERT OR UPDATE ON openexclusa.ad_rechteantraege
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_rechteantraege_audit();

-- Stellen: nur Einträge, die ad_angebot_eigen der Person anbietet (Leitung:
-- Katalog der eigenen Einheiten; IT: alle aktiven), und als Leitung nur für
-- Konten unter einer Einheit, die sie heute leitet. Dass das Konto existiert
-- und nicht geschützt ist, prüft der Server im Verzeichnis.
CREATE FUNCTION openexclusa.ad_rechteantrag_stellen(p_tenant uuid, p_katalog uuid, p_konto_guid bytea, p_konto_dn text,
    p_konto_name text, p_anmeldename text, p_grund text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    ich uuid := openexclusa.current_user_id();
    it boolean := openexclusa.ad_ist_it(p_tenant);
    k openexclusa.ad_katalog;
    st text := 'offen';
    neu uuid;
BEGIN
    IF ich IS NULL OR p_katalog IS NULL OR octet_length(p_konto_guid) <> 16 OR char_length(coalesce(p_konto_dn, '')) < 3
       OR char_length(coalesce(p_grund, '')) > 500 OR coalesce(p_grund, '') ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM openexclusa.ad_angebot_eigen(p_tenant) a WHERE a.id = p_katalog AND a.herkunft = 'katalog') THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    SELECT * INTO k FROM openexclusa.ad_katalog WHERE id = p_katalog AND tenant_id = p_tenant AND aktiv;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF NOT it AND NOT EXISTS (SELECT 1 FROM openexclusa.ad_leitungen l
                               WHERE l.tenant_id = p_tenant AND l.user_id = ich
                                 AND l.gueltig_ab <= openexclusa.heute() AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute())
                                 AND openexclusa.dn_unter(p_konto_dn, l.dn)) THEN
        RAISE EXCEPTION 'Das Konto liegt nicht in einer Einheit, die Sie leiten.' USING ERRCODE = '42501';
    END IF;
    IF (SELECT count(*) FROM openexclusa.ad_rechteantraege r WHERE r.tenant_id = p_tenant AND r.status IN ('besitzer', 'offen', 'genehmigt')) >= 2000 THEN
        RAISE EXCEPTION 'Höchstens 2000 offene Berechtigungsanträge je Mandant.' USING ERRCODE = '23514';
    END IF;
    IF (SELECT count(*) FROM openexclusa.ad_rechteantraege r WHERE r.beantragt_von = ich AND r.beantragt_am > now() - interval '1 day') >= 200 THEN
        RAISE EXCEPTION 'Höchstens 200 Berechtigungsanträge je Person und Tag.' USING ERRCODE = '23514';
    END IF;
    -- Besitzer, die nicht selbst beantragen, stimmen zuerst zu.
    IF EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                WHERE b.directory_id = k.directory_id AND b.gruppe_guid = k.gruppe_guid AND b.user_id <> ich) THEN
        st := 'besitzer';
    END IF;
    INSERT INTO openexclusa.ad_rechteantraege (tenant_id, directory_id, katalog_id, katalog_name, gruppe_guid, gruppe_dn, konto_guid, konto_dn,
                                               konto_name, anmeldename, grund, status, beantragt_von)
    VALUES (p_tenant, k.directory_id, k.id, k.name, k.gruppe_guid, k.gruppe_dn, p_konto_guid, p_konto_dn,
            left(coalesce(p_konto_name, ''), 300), left(coalesce(p_anmeldename, ''), 256), coalesce(p_grund, ''), st, ich)
    RETURNING id INTO neu;
    RETURN neu;
EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'Für dieses Konto läuft schon ein Antrag auf diese Berechtigung.' USING ERRCODE = '23505';
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantrag_stellen(uuid, uuid, bytea, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantrag_stellen(uuid, uuid, bytea, text, text, text, text) TO openexclusa_app;

-- Besitzer: nur über Anträge für die eigene Gruppe, nie über den eigenen.
CREATE FUNCTION openexclusa.ad_rechteantrag_besitzer(p_id uuid, p_ja boolean, p_text text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    ich uuid := openexclusa.current_user_id();
    a openexclusa.ad_rechteantraege;
BEGIN
    IF char_length(coalesce(p_text, '')) > 500 OR coalesce(p_text, '') ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO a FROM openexclusa.ad_rechteantraege WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR ich IS NULL OR NOT EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                                                WHERE b.directory_id = a.directory_id AND b.gruppe_guid = a.gruppe_guid AND b.user_id = ich) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.beantragt_von = ich THEN
        RAISE EXCEPTION 'Über den eigenen Antrag entscheidet eine andere Person.' USING ERRCODE = '42501';
    END IF;
    IF a.status <> 'besitzer' THEN
        RAISE EXCEPTION 'Der Antrag wartet nicht mehr auf einen Besitzer.' USING ERRCODE = '55000';
    END IF;
    UPDATE openexclusa.ad_rechteantraege
       SET status = CASE WHEN p_ja THEN 'offen' ELSE 'abgelehnt' END, besitzer_von = ich, besitzer_am = now(), besitzer_text = coalesce(p_text, '')
     WHERE id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantrag_besitzer(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantrag_besitzer(uuid, boolean, text) TO openexclusa_app;

-- IT: entscheidet über Anträge, die bei ihr liegen. „Ja“ setzt „genehmigt“;
-- der Server führt dann aus und meldet das Ergebnis. Nie über den eigenen.
CREATE FUNCTION openexclusa.ad_rechteantrag_it(p_id uuid, p_ja boolean, p_text text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    ich uuid := openexclusa.current_user_id();
    a openexclusa.ad_rechteantraege;
BEGIN
    IF char_length(coalesce(p_text, '')) > 500 OR coalesce(p_text, '') ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO a FROM openexclusa.ad_rechteantraege WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR ich IS NULL OR NOT openexclusa.ad_ist_it(a.tenant_id) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.beantragt_von = ich THEN
        RAISE EXCEPTION 'Über den eigenen Antrag entscheidet eine andere Person.' USING ERRCODE = '42501';
    END IF;
    IF a.status <> 'offen' THEN
        RAISE EXCEPTION 'Der Antrag liegt nicht bei der IT.' USING ERRCODE = '55000';
    END IF;
    UPDATE openexclusa.ad_rechteantraege
       SET status = CASE WHEN p_ja THEN 'genehmigt' ELSE 'abgelehnt' END, entschieden_von = ich, entschieden_am = now(), antwort = coalesce(p_text, '')
     WHERE id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantrag_it(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantrag_it(uuid, boolean, text) TO openexclusa_app;

-- Ergebnis der Ausführung: nur die Person, die genehmigt hat.
CREATE FUNCTION openexclusa.ad_rechteantrag_ergebnis(p_id uuid, p_ok boolean, p_fehler text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_rechteantraege
       SET status = CASE WHEN p_ok THEN 'erledigt' ELSE 'fehler' END, fehler = left(coalesce(p_fehler, ''), 500)
     WHERE id = p_id AND status = 'genehmigt' AND entschieden_von = openexclusa.current_user_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantrag_ergebnis(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantrag_ergebnis(uuid, boolean, text) TO openexclusa_app;

-- Zurückziehen: nur die beantragende Person, solange nichts entschieden ist.
CREATE FUNCTION openexclusa.ad_rechteantrag_zurueckziehen(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_rechteantraege SET status = 'zurueckgezogen'
     WHERE id = p_id AND status IN ('besitzer', 'offen') AND beantragt_von = openexclusa.current_user_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantrag_zurueckziehen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantrag_zurueckziehen(uuid) TO openexclusa_app;

-- Liste mit Namen: was die Person selbst beantragt hat (eigen), was sie als
-- Besitzer entscheidet (besitzer) und, für die IT, alles des Mandanten (it).
CREATE FUNCTION openexclusa.ad_rechteantraege_liste(p_tenant uuid)
    RETURNS TABLE(id uuid, nummer bigint, sicht text, katalog_name text, gruppe_dn text, konto_dn text, konto_name text, anmeldename text,
                  grund text, status text, beantragt_von text, beantragt_am timestamp with time zone, besitzer_von text, besitzer_text text,
                  entschieden_von text, antwort text, fehler text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT r.id, r.nummer,
           CASE WHEN r.beantragt_von = openexclusa.current_user_id() THEN 'eigen'
                WHEN r.status = 'besitzer' AND openexclusa.ad_rechteantrag_besitzer_von(r.directory_id, r.gruppe_guid) THEN 'besitzer'
                ELSE 'it' END,
           r.katalog_name, r.gruppe_dn, r.konto_dn, r.konto_name, r.anmeldename, r.grund, r.status,
           coalesce(nullif(u.display_name, ''), u.email), r.beantragt_am,
           coalesce(nullif(b.display_name, ''), b.email, ''), r.besitzer_text,
           coalesce(nullif(e.display_name, ''), e.email, ''), r.antwort, r.fehler
      FROM openexclusa.ad_rechteantraege r
      JOIN openexclusa.users u ON u.id = r.beantragt_von
      LEFT JOIN openexclusa.users b ON b.id = r.besitzer_von
      LEFT JOIN openexclusa.users e ON e.id = r.entschieden_von
     WHERE r.tenant_id = p_tenant
       AND (r.beantragt_von = openexclusa.current_user_id()
            OR openexclusa.ad_ist_it(p_tenant)
            OR (r.status = 'besitzer' AND openexclusa.ad_rechteantrag_besitzer_von(r.directory_id, r.gruppe_guid)))
       AND (r.status IN ('besitzer', 'offen', 'genehmigt') OR r.beantragt_am > now() - interval '60 days')
     ORDER BY r.beantragt_am DESC
     LIMIT 500;
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rechteantraege_liste(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rechteantraege_liste(uuid) TO openexclusa_app;
