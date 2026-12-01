-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Sicherheit: Drosselung schreibender Aktionen und Vier-Augen-Prinzip je
-- Mandant (einstellbar), Bestätigungen, Anker der Audit-Kette.

CREATE TABLE openexclusa.ad_sicherheit (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    vier_augen text[] DEFAULT '{}' NOT NULL,
    drossel_minute integer DEFAULT 20 NOT NULL,
    drossel_stunde integer DEFAULT 200 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_sicherheit_aktionen_check CHECK (vier_augen <@ ARRAY['anlegen', 'entsperren', 'kennwort', 'deaktivieren', 'aktivieren',
        'gruppe', 'austritt', 'wechsel', 'ablauf', 'angaben']::text[]),
    CONSTRAINT ad_sicherheit_drossel_check CHECK (drossel_minute BETWEEN 1 AND 1000 AND drossel_stunde BETWEEN 1 AND 10000)
);
ALTER TABLE openexclusa.ad_sicherheit ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_sicherheit_select ON openexclusa.ad_sicherheit FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
CREATE POLICY ad_sicherheit_write ON openexclusa.ad_sicherheit FOR ALL TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT ON openexclusa.ad_sicherheit TO openexclusa_app;
GRANT UPDATE (vier_augen, drossel_minute, drossel_stunde, updated_at) ON openexclusa.ad_sicherheit TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_sicherheit_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.sicherheit.geaendert',
        jsonb_build_object('vier_augen', NEW.vier_augen, 'drossel_minute', NEW.drossel_minute, 'drossel_stunde', NEW.drossel_stunde));
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_sicherheit_audit() FROM PUBLIC;
CREATE TRIGGER ad_sicherheit_audit AFTER INSERT OR UPDATE ON openexclusa.ad_sicherheit
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_sicherheit_audit();

-- Einstellungen, die für den Mandanten gelten: die eigenen und die aller
-- übergeordneten Mandanten zusammen, und zwar die strengeren: alle
-- Vier-Augen-Aktionen und die kleinsten Grenzen der Drosselung. Ein
-- Untermandant kann die Vorgabe von oben also nur verschärfen. p_ab_tiefe 1
-- liefert nur die Vorgabe von oben (für die Anzeige).
CREATE FUNCTION openexclusa.ad_sicherheit_fuer(p_tenant uuid, p_ab_tiefe integer DEFAULT 0)
        RETURNS TABLE(vier_augen text[], drossel_minute integer, drossel_stunde integer, vorhanden boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    WITH kette AS (
        SELECT s.* FROM openexclusa.ad_sicherheit s
          JOIN openexclusa.tenant_closure c ON c.ancestor = s.tenant_id AND c.descendant = p_tenant AND c.depth >= p_ab_tiefe)
    SELECT coalesce((SELECT array_agg(DISTINCT a ORDER BY a) FROM kette k, unnest(k.vier_augen) a), '{}'),
           coalesce((SELECT min(k.drossel_minute) FROM kette k), 20),
           coalesce((SELECT min(k.drossel_stunde) FROM kette k), 200),
           EXISTS (SELECT 1 FROM kette)
     WHERE p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser']))
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_sicherheit_fuer(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_sicherheit_fuer(uuid, integer) TO openexclusa_app;

-- Vier-Augen: eine Aktion wartet auf eine zweite Person. Gespeichert ist die
-- Anfrage ohne Kennwort; ausgeführt wird sie im Namen der Person, die
-- bestätigt (nie dieselbe, die beantragt hat).
CREATE TABLE openexclusa.ad_bestaetigungen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    art text NOT NULL,
    pfad text NOT NULL,
    konto_id text DEFAULT '' NOT NULL,
    konto_name text DEFAULT '' NOT NULL,
    daten jsonb NOT NULL,
    -- anzeige: was die zweite Person vor dem Bestätigen sieht (Feld, Wert,
    -- bei Angaben alt → neu; OUs und Gruppen als Namen), beim Beantragen
    -- aus daten erzeugt.
    anzeige jsonb DEFAULT '[]' NOT NULL,
    beantragt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    beantragt_am timestamp with time zone DEFAULT now() NOT NULL,
    status text DEFAULT 'offen' NOT NULL,
    entschieden_von uuid REFERENCES openexclusa.users (id),
    entschieden_am timestamp with time zone,
    ergebnis jsonb DEFAULT '{}' NOT NULL,
    CONSTRAINT ad_bestaetigungen_art_check CHECK (art IN ('anlegen', 'entsperren', 'kennwort', 'deaktivieren', 'aktivieren', 'gruppe', 'austritt',
        'wechsel', 'ablauf', 'angaben')),
    CONSTRAINT ad_bestaetigungen_pfad_check CHECK (pfad ~ '^[a-z]+(/[0-9a-f-]{36}/[a-z]+)?$'),
    CONSTRAINT ad_bestaetigungen_konto_check CHECK (konto_id ~ '^([0-9a-f-]{36})?$' AND char_length(konto_name) <= 300),
    CONSTRAINT ad_bestaetigungen_daten_check CHECK (jsonb_typeof(daten) = 'object' AND octet_length(daten::text) <= 8192
        AND NOT daten ? 'kennwort'),
    CONSTRAINT ad_bestaetigungen_anzeige_check CHECK (jsonb_typeof(anzeige) = 'array' AND octet_length(anzeige::text) <= 16384),
    CONSTRAINT ad_bestaetigungen_status_check CHECK (status IN ('offen', 'laeuft', 'ausgefuehrt', 'abgelehnt', 'fehler', 'abgelaufen'))
);
CREATE INDEX ad_bestaetigungen_offen ON openexclusa.ad_bestaetigungen (tenant_id, status, beantragt_am);

ALTER TABLE openexclusa.ad_bestaetigungen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_bestaetigungen_select ON openexclusa.ad_bestaetigungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY ad_bestaetigungen_insert ON openexclusa.ad_bestaetigungen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
                AND beantragt_von = openexclusa.current_user_id() AND status = 'offen' AND entschieden_von IS NULL);
GRANT SELECT ON openexclusa.ad_bestaetigungen TO openexclusa_app;
GRANT INSERT (tenant_id, art, pfad, konto_id, konto_name, daten, anzeige, beantragt_von) ON openexclusa.ad_bestaetigungen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_bestaetigungen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.vier_augen.beantragt',
            jsonb_build_object('bestaetigung', NEW.id, 'art', NEW.art, 'konto', NEW.konto_name, 'id', NEW.konto_id));
    ELSIF NEW.status IS DISTINCT FROM OLD.status AND NEW.status <> 'laeuft' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.vier_augen.' || NEW.status,
            jsonb_build_object('bestaetigung', NEW.id, 'art', NEW.art, 'konto', NEW.konto_name, 'id', NEW.konto_id,
                               'beantragt_von', NEW.beantragt_von));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_bestaetigungen_audit() FROM PUBLIC;
CREATE TRIGGER ad_bestaetigungen_audit AFTER INSERT OR UPDATE ON openexclusa.ad_bestaetigungen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_bestaetigungen_audit();

-- Übernehmen zum Ausführen: offen, nicht älter als sieben Tage, nicht von
-- der eigenen Person, mit Rolle Admin oder Verwalter.
CREATE FUNCTION openexclusa.ad_bestaetigung_uebernehmen(p_id uuid) RETURNS TABLE(art text, pfad text, daten jsonb, beantragt_von uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    b openexclusa.ad_bestaetigungen;
BEGIN
    SELECT * INTO b FROM openexclusa.ad_bestaetigungen WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR coalesce(openexclusa.ad_rolle(b.tenant_id), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF b.status <> 'offen' THEN
        RAISE EXCEPTION 'schon entschieden' USING ERRCODE = '55000';
    END IF;
    IF b.beantragt_von = openexclusa.current_user_id() THEN
        RAISE EXCEPTION 'eigene Aktion' USING ERRCODE = '42501';
    END IF;
    IF b.beantragt_am < now() - interval '7 days' THEN
        UPDATE openexclusa.ad_bestaetigungen SET status = 'abgelaufen', entschieden_am = now() WHERE id = p_id;
        RETURN;
    END IF;
    UPDATE openexclusa.ad_bestaetigungen SET status = 'laeuft', entschieden_von = openexclusa.current_user_id(), entschieden_am = now()
     WHERE id = p_id;
    RETURN QUERY SELECT b.art, b.pfad, b.daten, b.beantragt_von;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_bestaetigung_uebernehmen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_bestaetigung_uebernehmen(uuid) TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_bestaetigung_ergebnis(p_id uuid, p_status text, p_ergebnis jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF p_status NOT IN ('ausgefuehrt', 'fehler') THEN
        RAISE EXCEPTION 'ungültiger Status' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_bestaetigungen SET status = p_status, ergebnis = coalesce(p_ergebnis, '{}')
     WHERE id = p_id AND status = 'laeuft' AND entschieden_von = openexclusa.current_user_id();
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_bestaetigung_ergebnis(uuid, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_bestaetigung_ergebnis(uuid, text, jsonb) TO openexclusa_app;

-- Hängengebliebene Ausführungen (Absturz, Abbruch): nach einer Stunde
-- „fehler“ mit Hinweis, damit nichts unbemerkt im Zustand „läuft“ bleibt.
CREATE FUNCTION openexclusa.ad_bestaetigungen_aufraeumen() RETURNS integer
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    WITH x AS (
        UPDATE openexclusa.ad_bestaetigungen SET status = 'fehler',
               ergebnis = jsonb_build_object('fehler', 'Ausführung abgebrochen; bitte im Verzeichnis prüfen, ob die Änderung angekommen ist')
         WHERE status = 'laeuft' AND entschieden_am < now() - interval '1 hour'
        RETURNING 1)
    SELECT count(*)::integer FROM x
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_bestaetigungen_aufraeumen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_bestaetigungen_aufraeumen() TO openexclusa_dienst;

-- Ablehnen: zweite Person; die eigene Anfrage zurückziehen darf man selbst.
CREATE FUNCTION openexclusa.ad_bestaetigung_ablehnen(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    b openexclusa.ad_bestaetigungen;
BEGIN
    SELECT * INTO b FROM openexclusa.ad_bestaetigungen WHERE id = p_id AND status = 'offen' FOR UPDATE;
    IF NOT FOUND OR coalesce(openexclusa.ad_rolle(b.tenant_id), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    UPDATE openexclusa.ad_bestaetigungen SET status = 'abgelehnt', entschieden_von = openexclusa.current_user_id(), entschieden_am = now()
     WHERE id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_bestaetigung_ablehnen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_bestaetigung_ablehnen(uuid) TO openexclusa_app;

-- Konten mit Rechten in OpenExclusa: Personen, die Admin, Verwalter oder
-- Betreiber sind und sich über das Verzeichnis oder Firmen-Login anmelden.
-- Ihre AD-Konten ändert OpenExclusa nicht: Sonst setzte ein Verwalter das
-- AD-Kennwort eines Admins und meldete sich als Admin an. Kennung: objectGUID
-- (hex) bei LDAP, sonst die Adresse (UPN oder mail).
CREATE FUNCTION openexclusa.ad_konten_mit_rechten() RETURNS TABLE(external_id text, email text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT lower(coalesce(CASE WHEN u.auth_source = 'ldap' THEN u.external_id END, '')), lower(u.email)
      FROM openexclusa.users u
     WHERE NOT u.disabled AND u.auth_source IN ('ldap', 'oidc')
       AND (u.platform_operator OR EXISTS (SELECT 1 FROM openexclusa.role_assignments r WHERE r.user_id = u.id AND r.role IN ('admin', 'verwalter')))
       AND (openexclusa.current_user_id() IS NULL
            OR EXISTS (SELECT 1 FROM openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])))
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_konten_mit_rechten() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_konten_mit_rechten() TO openexclusa_app, openexclusa_dienst;

-- Anker der Audit-Kette: Stand (Nummer und Hash des letzten Eintrags) zum
-- Mitnehmen nach außen. Prüfen: Liegt der Eintrag mit dieser Nummer noch mit
-- diesem Hash in einer unversehrten Kette?
CREATE TABLE openexclusa.audit_anker (
    chain_seq bigint NOT NULL PRIMARY KEY,
    hash bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL
);
ALTER TABLE openexclusa.audit_anker ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION openexclusa.audit_anker_setzen() RETURNS TABLE(chain_seq bigint, hash bytea, at timestamp with time zone, anzahl bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    s bigint;
    h bytea;
    t timestamp with time zone;
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    PERFORM openexclusa.audit_write(NULL, 'audit.anker', '{}'::jsonb);
    SELECT a.chain_seq, a.hash, a.at INTO s, h, t FROM openexclusa.audit_log a ORDER BY a.chain_seq DESC LIMIT 1;
    INSERT INTO openexclusa.audit_anker (chain_seq, hash, created_by) VALUES (s, h, openexclusa.current_user_id())
        ON CONFLICT DO NOTHING;
    RETURN QUERY SELECT s, h, t, (SELECT count(*) FROM openexclusa.audit_log);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.audit_anker_setzen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.audit_anker_setzen() TO openexclusa_app;

-- Ergebnis: 'ok', 'abweichend' (Hash an dieser Stelle anders), 'fehlt'
-- (Eintrag nicht mehr da) oder 'kette' (Kette bis dahin gebrochen, mit Nummer).
CREATE FUNCTION openexclusa.audit_anker_pruefen(p_seq bigint, p_hash bytea) RETURNS TABLE(ergebnis text, bruch bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    h bytea;
    b bigint;
BEGIN
    IF NOT openexclusa.is_platform_operator() AND current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    b := openexclusa.audit_verify();
    IF b IS NOT NULL AND b <= p_seq THEN
        RETURN QUERY SELECT 'kette'::text, b;
        RETURN;
    END IF;
    SELECT a.hash INTO h FROM openexclusa.audit_log a WHERE a.chain_seq = p_seq;
    IF h IS NULL THEN
        RETURN QUERY SELECT 'fehlt'::text, NULL::bigint;
    ELSIF h <> p_hash THEN
        RETURN QUERY SELECT 'abweichend'::text, NULL::bigint;
    ELSE
        RETURN QUERY SELECT 'ok'::text, NULL::bigint;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.audit_anker_pruefen(bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.audit_anker_pruefen(bigint, bytea) TO openexclusa_app;

-- Konten ohne Antrag: welche Konto-IDs hat ein erledigter Antrag (Eintritt)?
CREATE FUNCTION openexclusa.ad_konten_mit_antrag(p_tenant uuid) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.konto_id FROM openexclusa.ad_antraege a
     WHERE a.tenant_id = p_tenant AND a.status = 'erledigt' AND a.konto_id <> ''
       AND coalesce(openexclusa.ad_rolle(p_tenant), '') <> ''
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_konten_mit_antrag(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_konten_mit_antrag(uuid) TO openexclusa_app;
