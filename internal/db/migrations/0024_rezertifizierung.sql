-- SPDX-License-Identifier: AGPL-3.0-only

-- Rezertifizierung durch die Leitung: Ein Admin startet eine Runde; der
-- Server hält für jedes Konto der freigegebenen OUs seine vergebbaren
-- Gruppen fest und ordnet sie der zuständigen Leitung zu. Die Leitung
-- entscheidet je Mitgliedschaft „behalten“ oder „entfernen“. Entfernt wird
-- erst, wenn Verwalter oder Admins es ausführen, mit ihren Rechten und den
-- Prüfungen des Schutzes. Was unbeantwortet bleibt, bleibt bestehen.

CREATE TABLE openexclusa.ad_rezert_runden (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    titel text NOT NULL,
    frist date NOT NULL,
    status text DEFAULT 'offen' NOT NULL,
    erstellt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    abgeschlossen_am timestamp with time zone,
    daten jsonb DEFAULT '{}' NOT NULL,
    CONSTRAINT ad_rezert_runden_titel_check CHECK (char_length(btrim(titel)) BETWEEN 1 AND 120 AND titel !~ '[[:cntrl:]]'),
    CONSTRAINT ad_rezert_runden_status_check CHECK (status IN ('offen', 'abgeschlossen')),
    CONSTRAINT ad_rezert_runden_daten_check CHECK (jsonb_typeof(daten) = 'object' AND octet_length(daten::text) <= 4096)
);
CREATE INDEX ad_rezert_runden_tenant ON openexclusa.ad_rezert_runden (tenant_id, erstellt_am);

CREATE TABLE openexclusa.ad_rezert_posten (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    runde_id uuid NOT NULL REFERENCES openexclusa.ad_rezert_runden (id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    leitung_id uuid NOT NULL REFERENCES openexclusa.users (id) ON DELETE CASCADE,
    einheit_dn text NOT NULL,
    konto_guid bytea NOT NULL,
    konto_dn text NOT NULL,
    konto_name text NOT NULL,
    anmeldename text NOT NULL,
    gruppe_guid bytea NOT NULL,
    gruppe_dn text NOT NULL,
    entscheidung text,
    kommentar text DEFAULT '' NOT NULL,
    entschieden_am timestamp with time zone,
    ausfuehrung text,
    ausgefuehrt_von uuid REFERENCES openexclusa.users (id),
    ausgefuehrt_am timestamp with time zone,
    fehler text DEFAULT '' NOT NULL,
    CONSTRAINT ad_rezert_posten_guid_check CHECK (octet_length(konto_guid) = 16 AND octet_length(gruppe_guid) = 16),
    CONSTRAINT ad_rezert_posten_text_check CHECK (char_length(einheit_dn) <= 1000 AND char_length(konto_dn) <= 1000 AND char_length(gruppe_dn) <= 1000
        AND char_length(konto_name) <= 300 AND char_length(anmeldename) <= 300 AND char_length(kommentar) <= 300 AND char_length(fehler) <= 500
        AND konto_name !~ '[[:cntrl:]]' AND kommentar !~ '[[:cntrl:]]'),
    CONSTRAINT ad_rezert_posten_entscheidung_check CHECK (entscheidung IS NULL OR entscheidung IN ('behalten', 'entfernen')),
    CONSTRAINT ad_rezert_posten_ausfuehrung_check CHECK (ausfuehrung IS NULL OR (entscheidung = 'entfernen' AND ausfuehrung IN ('entfernt', 'schon_weg', 'fehler'))),
    CONSTRAINT ad_rezert_posten_einmal UNIQUE (runde_id, leitung_id, konto_guid, gruppe_guid)
);
CREATE INDEX ad_rezert_posten_leitung ON openexclusa.ad_rezert_posten (leitung_id, runde_id);

ALTER TABLE openexclusa.ad_rezert_runden ENABLE ROW LEVEL SECURITY;
ALTER TABLE openexclusa.ad_rezert_posten ENABLE ROW LEVEL SECURITY;
-- Eigene Posten in der Runde? Ohne Zeilensicherheit gelesen, damit sich die
-- Regeln von Runden und Posten nicht gegenseitig aufrufen.
CREATE FUNCTION openexclusa.ad_rezert_eigene_runde(p_runde uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT EXISTS (SELECT 1 FROM openexclusa.ad_rezert_posten p WHERE p.runde_id = p_runde AND p.leitung_id = openexclusa.current_user_id());
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_eigene_runde(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rezert_eigene_runde(uuid) TO openexclusa_app;

CREATE POLICY ad_rezert_runden_select ON openexclusa.ad_rezert_runden FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR openexclusa.ad_rezert_eigene_runde(id));
CREATE POLICY ad_rezert_runden_insert ON openexclusa.ad_rezert_runden FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()) AND erstellt_von = openexclusa.current_user_id() AND status = 'offen'
                AND directory_id IN (SELECT a.id FROM openexclusa.ad_anbindung(tenant_id) a));
GRANT SELECT ON openexclusa.ad_rezert_runden TO openexclusa_app;
GRANT INSERT (tenant_id, directory_id, titel, frist, erstellt_von, daten) ON openexclusa.ad_rezert_runden TO openexclusa_app;

CREATE POLICY ad_rezert_posten_select ON openexclusa.ad_rezert_posten FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])) OR leitung_id = openexclusa.current_user_id());
-- Posten legt nur ein Admin an, nur in eine offene Runde des Mandanten und nur
-- für eine Person, die im Mandanten eine Rolle hat.
CREATE POLICY ad_rezert_posten_insert ON openexclusa.ad_rezert_posten FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND EXISTS (SELECT 1 FROM openexclusa.ad_rezert_runden r WHERE r.id = runde_id AND r.tenant_id = ad_rezert_posten.tenant_id AND r.status = 'offen')
                AND openexclusa.person_in_tenant(leitung_id, tenant_id)
                AND entscheidung IS NULL AND ausfuehrung IS NULL);
GRANT SELECT ON openexclusa.ad_rezert_posten TO openexclusa_app;
GRANT INSERT (runde_id, tenant_id, leitung_id, einheit_dn, konto_guid, konto_dn, konto_name, anmeldename, gruppe_guid, gruppe_dn)
    ON openexclusa.ad_rezert_posten TO openexclusa_app;

-- Höchstens 20000 Posten je Runde und 20 offene Runden je Mandant.
CREATE FUNCTION openexclusa.ad_rezert_grenzen() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_TABLE_NAME = 'ad_rezert_runden' THEN
        IF (SELECT count(*) FROM openexclusa.ad_rezert_runden r WHERE r.tenant_id = NEW.tenant_id AND r.status = 'offen') >= 20 THEN
            RAISE EXCEPTION 'Höchstens 20 offene Runden je Mandant.' USING ERRCODE = '23514';
        END IF;
        IF NEW.frist < openexclusa.heute() OR NEW.frist > openexclusa.heute() + 365 THEN
            RAISE EXCEPTION 'Die Frist liegt zwischen heute und in einem Jahr.' USING ERRCODE = '23514';
        END IF;
    ELSIF (SELECT count(*) FROM openexclusa.ad_rezert_posten p WHERE p.runde_id = NEW.runde_id) >= 20000 THEN
        RAISE EXCEPTION 'Höchstens 20000 Mitgliedschaften je Runde.' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_grenzen() FROM PUBLIC;
CREATE TRIGGER ad_rezert_runden_grenzen BEFORE INSERT ON openexclusa.ad_rezert_runden FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_rezert_grenzen();
CREATE TRIGGER ad_rezert_posten_grenzen BEFORE INSERT ON openexclusa.ad_rezert_posten FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_rezert_grenzen();

CREATE FUNCTION openexclusa.ad_rezert_runden_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.rezert.gestartet',
            jsonb_build_object('runde', NEW.id, 'titel', NEW.titel, 'frist', NEW.frist, 'daten', NEW.daten));
    ELSIF NEW.status = 'abgeschlossen' AND OLD.status <> 'abgeschlossen' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.rezert.abgeschlossen',
            jsonb_build_object('runde', NEW.id, 'titel', NEW.titel, 'daten', NEW.daten));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_runden_audit() FROM PUBLIC;
CREATE TRIGGER ad_rezert_runden_audit AFTER INSERT OR UPDATE ON openexclusa.ad_rezert_runden
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_rezert_runden_audit();

-- Entscheiden: nur die Leitung des Postens, nur in offenen Runden (auch nach
-- der Frist, bis die Runde abgeschlossen ist), nur bis zur Ausführung.
CREATE FUNCTION openexclusa.ad_rezert_entscheiden(p_posten uuid[], p_entscheidung text, p_kommentar text) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    n integer;
    t uuid;
    runden uuid[];
BEGIN
    IF p_entscheidung NOT IN ('behalten', 'entfernen') OR cardinality(p_posten) > 2000
       OR char_length(coalesce(p_kommentar, '')) > 300 OR coalesce(p_kommentar, '') ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    WITH ok AS (
        UPDATE openexclusa.ad_rezert_posten p
           SET entscheidung = p_entscheidung, kommentar = coalesce(p_kommentar, ''), entschieden_am = now()
          FROM openexclusa.ad_rezert_runden r
         WHERE p.id = ANY (p_posten) AND p.leitung_id = openexclusa.current_user_id() AND r.id = p.runde_id AND r.status = 'offen'
           AND p.ausfuehrung IS NULL
        RETURNING p.tenant_id, p.runde_id)
    SELECT count(*), min(tenant_id::text)::uuid, array_agg(DISTINCT runde_id) INTO n, t, runden FROM ok;
    IF n > 0 THEN
        PERFORM openexclusa.audit_write(t, 'ad.rezert.entschieden',
            jsonb_build_object('runden', runden, 'anzahl', n, 'entscheidung', p_entscheidung, 'kommentar', coalesce(p_kommentar, '')));
    END IF;
    RETURN n;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_entscheiden(uuid[], text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rezert_entscheiden(uuid[], text, text) TO openexclusa_app;

-- Ergebnis einer Entfernung: nur Admins und Verwalter des Mandanten, nur für
-- Posten mit „entfernen“, die noch nicht ausgeführt sind.
CREATE FUNCTION openexclusa.ad_rezert_ausgefuehrt(p_posten uuid, p_ergebnis text, p_fehler text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_rezert_posten p
       SET ausfuehrung = p_ergebnis, ausgefuehrt_von = openexclusa.current_user_id(), ausgefuehrt_am = now(), fehler = left(coalesce(p_fehler, ''), 500)
     WHERE p.id = p_posten AND p.entscheidung = 'entfernen' AND (p.ausfuehrung IS NULL OR p.ausfuehrung = 'fehler')
       AND coalesce(openexclusa.ad_rolle(p.tenant_id), '') IN ('admin', 'verwalter');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_ausgefuehrt(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rezert_ausgefuehrt(uuid, text, text) TO openexclusa_app;

-- Abschließen: nur Admins. Danach entscheidet niemand mehr.
CREATE FUNCTION openexclusa.ad_rezert_abschliessen(p_runde uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_rezert_runden r SET status = 'abgeschlossen', abgeschlossen_am = now(),
           daten = r.daten || (SELECT jsonb_build_object('behalten', count(*) FILTER (WHERE p.entscheidung = 'behalten'),
                                                         'entfernen', count(*) FILTER (WHERE p.entscheidung = 'entfernen'),
                                                         'offen', count(*) FILTER (WHERE p.entscheidung IS NULL),
                                                         'entfernt', count(*) FILTER (WHERE p.ausfuehrung IN ('entfernt', 'schon_weg')))
                                 FROM openexclusa.ad_rezert_posten p WHERE p.runde_id = r.id)
     WHERE r.id = p_runde AND r.status = 'offen' AND r.tenant_id IN (SELECT openexclusa.admin_tenants());
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_abschliessen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rezert_abschliessen(uuid) TO openexclusa_app;

-- Stand je Leitung (für Admins und Verwalter), mit Namen.
CREATE FUNCTION openexclusa.ad_rezert_stand(p_runde uuid)
    RETURNS TABLE(leitung_id uuid, name text, gesamt bigint, behalten bigint, entfernen bigint, offen bigint, entfernt bigint, fehler bigint)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT p.leitung_id, coalesce(nullif(u.display_name, ''), u.email), count(*),
           count(*) FILTER (WHERE p.entscheidung = 'behalten'), count(*) FILTER (WHERE p.entscheidung = 'entfernen'),
           count(*) FILTER (WHERE p.entscheidung IS NULL), count(*) FILTER (WHERE p.ausfuehrung IN ('entfernt', 'schon_weg')),
           count(*) FILTER (WHERE p.ausfuehrung = 'fehler')
      FROM openexclusa.ad_rezert_posten p JOIN openexclusa.users u ON u.id = p.leitung_id
      JOIN openexclusa.ad_rezert_runden r ON r.id = p.runde_id
     WHERE p.runde_id = p_runde AND coalesce(openexclusa.ad_rolle(r.tenant_id), '') IN ('admin', 'verwalter')
     GROUP BY p.leitung_id, u.display_name, u.email
     ORDER BY 2
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rezert_stand(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rezert_stand(uuid) TO openexclusa_app;

-- Mail an die Leitungen beim Start.
ALTER TABLE openexclusa.mail_templates DROP CONSTRAINT mail_templates_kind_check;
ALTER TABLE openexclusa.mail_templates ADD CONSTRAINT mail_templates_kind_check CHECK (kind IN ('antrag.neu', 'antrag.erledigt',
    'antrag.abgelehnt', 'konto.zugang', 'mitteilung.leitung', 'mitteilung.erinnerung', 'mitteilung.eskalation', 'mitteilung.klaeren',
    'antrag.rueckfrage', 'antrag.angenommen', 'rezert.start'));
ALTER TABLE openexclusa.mail_outbox DROP CONSTRAINT mail_outbox_kind_check;
ALTER TABLE openexclusa.mail_outbox ADD CONSTRAINT mail_outbox_kind_check CHECK (kind IN ('test', 'antrag.neu', 'antrag.erledigt',
    'antrag.abgelehnt', 'konto.zugang', 'auftrag', 'mitteilung.leitung', 'mitteilung.erinnerung', 'mitteilung.eskalation',
    'mitteilung.klaeren', 'antrag.rueckfrage', 'antrag.angenommen', 'rezert.start'));
