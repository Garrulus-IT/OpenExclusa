-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Protokolle für Eintritt, Wechsel und Austritt und ihre Übergabe an ein
-- Dokumentenmanagementsystem (DMS, über die DMS-App-API) und an ein
-- Ticketsystem (OpenPforte über /api/ext/v1/tickets).
--
-- Ein Protokoll entsteht, wenn der Vorgang im Verzeichnis ausgeführt ist
-- (sofort oder beim geplanten Lauf am Stichtag). Sein Inhalt steht als jsonb
-- fest; das PDF erzeugt der Server daraus bei Bedarf immer gleich. Was ans
-- DMS ging, belegt die gespeicherte Prüfsumme des PDF.
--
-- Die Anbindungen gelten je Mandant. Die API-Schlüssel liegen versiegelt
-- (AES-GCM mit dem Hauptschlüssel, an Mandant und Adresse gebunden) und
-- sind für die Sitzungsrolle nicht lesbar.

CREATE TABLE openexclusa.ad_anbindungen (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    dms_aktiv boolean DEFAULT false NOT NULL,
    dms_url text DEFAULT '' NOT NULL,
    dms_repo text DEFAULT '' NOT NULL,
    dms_quelle text DEFAULT '/openexclusa/protokolle' NOT NULL,
    dms_kategorie text DEFAULT '' NOT NULL,
    dms_felder jsonb DEFAULT '{}'::jsonb NOT NULL,
    dms_arten text[] DEFAULT ARRAY['eintritt', 'wechsel', 'austritt'] NOT NULL,
    dms_ca_pem text DEFAULT '' NOT NULL,
    dms_schluessel_enc bytea,
    ticket_aktiv boolean DEFAULT false NOT NULL,
    ticket_url text DEFAULT '' NOT NULL,
    ticket_arten text[] DEFAULT '{}' NOT NULL,
    ticket_prioritaet text DEFAULT 'normal' NOT NULL,
    ticket_link text DEFAULT '' NOT NULL,
    ticket_ca_pem text DEFAULT '' NOT NULL,
    ticket_schluessel_enc bytea,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_anbindungen_url_check CHECK (
        (dms_url = '' OR dms_url ~ '^https://[^\s/?#@]+(/[^\s?#]*)?$') AND char_length(dms_url) <= 300
        AND (ticket_url = '' OR ticket_url ~ '^https://[^\s/?#@]+(/[^\s?#]*)?$') AND char_length(ticket_url) <= 300),
    CONSTRAINT ad_anbindungen_text_check CHECK (
        dms_repo ~ '^[A-Za-z0-9._-]{0,100}$' AND char_length(dms_quelle) BETWEEN 1 AND 200 AND dms_quelle !~ '[[:space:][:cntrl:]]'
        AND char_length(dms_kategorie) <= 100 AND dms_kategorie !~ '[[:cntrl:]]'
        AND char_length(dms_ca_pem) <= 20000 AND char_length(ticket_ca_pem) <= 20000
        AND char_length(ticket_link) <= 300 AND ticket_link !~ '[[:space:][:cntrl:]]'
        AND octet_length(dms_felder::text) <= 8000),
    CONSTRAINT ad_anbindungen_arten_check CHECK (
        dms_arten <@ ARRAY['eintritt', 'wechsel', 'austritt'] AND ticket_arten <@ ARRAY['eintritt', 'wechsel', 'austritt']),
    CONSTRAINT ad_anbindungen_prio_check CHECK (ticket_prioritaet IN ('low', 'normal', 'high', 'urgent'))
);
ALTER TABLE openexclusa.ad_anbindungen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_anbindungen_select ON openexclusa.ad_anbindungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT (tenant_id, dms_aktiv, dms_url, dms_repo, dms_quelle, dms_kategorie, dms_felder, dms_arten, dms_ca_pem,
              ticket_aktiv, ticket_url, ticket_arten, ticket_prioritaet, ticket_link, ticket_ca_pem, updated_at)
    ON openexclusa.ad_anbindungen TO openexclusa_app;

-- Ob ein Schlüssel hinterlegt ist (ohne ihn zu zeigen).
CREATE FUNCTION openexclusa.ad_anbindung_schluessel_da(p_tenant uuid) RETURNS TABLE(dms boolean, ticket boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.dms_schluessel_enc IS NOT NULL, a.ticket_schluessel_enc IS NOT NULL
      FROM openexclusa.ad_anbindungen a
     WHERE a.tenant_id = p_tenant AND p_tenant IN (SELECT openexclusa.admin_tenants())
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_schluessel_da(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung_schluessel_da(uuid) TO openexclusa_app;

-- Speichern (nur Admins des Mandanten). Schlüssel: NULL = unverändert,
-- leeres bytea = entfernen, sonst der versiegelte neue Schlüssel. Ändert
-- sich die Adresse, muss der Schlüssel neu kommen (er ist daran gebunden).
CREATE FUNCTION openexclusa.ad_anbindung_speichern(p_tenant uuid, p_daten jsonb, p_dms_schluessel bytea, p_ticket_schluessel bytea)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    alt openexclusa.ad_anbindungen;
    d jsonb := coalesce(p_daten, '{}'::jsonb);
    dk bytea;
    tk bytea;
BEGIN
    IF p_tenant IS NULL OR p_tenant NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO alt FROM openexclusa.ad_anbindungen WHERE tenant_id = p_tenant FOR UPDATE;
    dk := CASE WHEN p_dms_schluessel IS NULL THEN alt.dms_schluessel_enc WHEN octet_length(p_dms_schluessel) = 0 THEN NULL ELSE p_dms_schluessel END;
    tk := CASE WHEN p_ticket_schluessel IS NULL THEN alt.ticket_schluessel_enc WHEN octet_length(p_ticket_schluessel) = 0 THEN NULL ELSE p_ticket_schluessel END;
    IF p_dms_schluessel IS NULL AND alt.tenant_id IS NOT NULL AND alt.dms_url IS DISTINCT FROM d->>'dms_url' THEN
        dk := NULL;
    END IF;
    IF p_ticket_schluessel IS NULL AND alt.tenant_id IS NOT NULL AND alt.ticket_url IS DISTINCT FROM d->>'ticket_url' THEN
        tk := NULL;
    END IF;
    INSERT INTO openexclusa.ad_anbindungen AS a (tenant_id, dms_aktiv, dms_url, dms_repo, dms_quelle, dms_kategorie, dms_felder, dms_arten,
            dms_ca_pem, dms_schluessel_enc, ticket_aktiv, ticket_url, ticket_arten, ticket_prioritaet, ticket_link, ticket_ca_pem,
            ticket_schluessel_enc, updated_at)
    VALUES (p_tenant, coalesce((d->>'dms_aktiv')::boolean, false), coalesce(d->>'dms_url', ''), coalesce(d->>'dms_repo', ''),
            coalesce(nullif(d->>'dms_quelle', ''), '/openexclusa/protokolle'), coalesce(d->>'dms_kategorie', ''),
            coalesce(d->'dms_felder', '{}'::jsonb),
            coalesce(ARRAY(SELECT jsonb_array_elements_text(d->'dms_arten')), '{}'), coalesce(d->>'dms_ca_pem', ''), dk,
            coalesce((d->>'ticket_aktiv')::boolean, false), coalesce(d->>'ticket_url', ''),
            coalesce(ARRAY(SELECT jsonb_array_elements_text(d->'ticket_arten')), '{}'), coalesce(nullif(d->>'ticket_prioritaet', ''), 'normal'),
            coalesce(d->>'ticket_link', ''), coalesce(d->>'ticket_ca_pem', ''), tk, now())
    ON CONFLICT (tenant_id) DO UPDATE SET dms_aktiv = EXCLUDED.dms_aktiv, dms_url = EXCLUDED.dms_url, dms_repo = EXCLUDED.dms_repo,
        dms_quelle = EXCLUDED.dms_quelle, dms_kategorie = EXCLUDED.dms_kategorie, dms_felder = EXCLUDED.dms_felder,
        dms_arten = EXCLUDED.dms_arten, dms_ca_pem = EXCLUDED.dms_ca_pem, dms_schluessel_enc = EXCLUDED.dms_schluessel_enc,
        ticket_aktiv = EXCLUDED.ticket_aktiv, ticket_url = EXCLUDED.ticket_url, ticket_arten = EXCLUDED.ticket_arten,
        ticket_prioritaet = EXCLUDED.ticket_prioritaet, ticket_link = EXCLUDED.ticket_link, ticket_ca_pem = EXCLUDED.ticket_ca_pem,
        ticket_schluessel_enc = EXCLUDED.ticket_schluessel_enc, updated_at = now();
    PERFORM openexclusa.audit_write(p_tenant, 'ad.anbindung.geaendert', jsonb_build_object(
        'dms_aktiv', coalesce((d->>'dms_aktiv')::boolean, false), 'dms_url', coalesce(d->>'dms_url', ''),
        'dms_schluessel', CASE WHEN p_dms_schluessel IS NULL THEN 'unverändert' WHEN octet_length(p_dms_schluessel) = 0 THEN 'entfernt' ELSE 'neu' END,
        'ticket_aktiv', coalesce((d->>'ticket_aktiv')::boolean, false), 'ticket_url', coalesce(d->>'ticket_url', ''),
        'ticket_schluessel', CASE WHEN p_ticket_schluessel IS NULL THEN 'unverändert' WHEN octet_length(p_ticket_schluessel) = 0 THEN 'entfernt' ELSE 'neu' END));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_speichern(uuid, jsonb, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung_speichern(uuid, jsonb, bytea, bytea) TO openexclusa_app;

-- Für den Server (Versand, Prüfen): alles samt versiegelter Schlüssel.
CREATE FUNCTION openexclusa.ad_anbindung_lesen(p_tenant uuid) RETURNS SETOF openexclusa.ad_anbindungen
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT * FROM openexclusa.ad_anbindungen WHERE tenant_id = p_tenant
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_lesen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung_lesen(uuid) TO openexclusa_dienst;

CREATE TABLE openexclusa.ad_protokolle (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    nummer bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    art text NOT NULL,
    konto_id text NOT NULL,
    konto_name text DEFAULT '' NOT NULL,
    anmeldename text DEFAULT '' NOT NULL,
    personalnummer text DEFAULT '' NOT NULL,
    einheit text DEFAULT '' NOT NULL,
    stichtag date NOT NULL,
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    erstellt_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    erstellt_von_name text DEFAULT '' NOT NULL,
    inhalt jsonb DEFAULT '{}'::jsonb NOT NULL,
    ticket text DEFAULT '' NOT NULL,
    dms_status text DEFAULT 'aus' NOT NULL,
    dms_id text DEFAULT '' NOT NULL,
    dms_pdf_sha256 text DEFAULT '' NOT NULL,
    dms_gesendet_am timestamp with time zone,
    dms_versuche integer DEFAULT 0 NOT NULL,
    dms_fehler text DEFAULT '' NOT NULL,
    dms_naechster timestamp with time zone DEFAULT now() NOT NULL,
    ticket_status text DEFAULT 'aus' NOT NULL,
    ticket_nummer bigint,
    ticket_adresse text DEFAULT '' NOT NULL,
    ticket_versuche integer DEFAULT 0 NOT NULL,
    ticket_fehler text DEFAULT '' NOT NULL,
    ticket_naechster timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_protokolle_art_check CHECK (art IN ('eintritt', 'wechsel', 'austritt')),
    CONSTRAINT ad_protokolle_status_check CHECK (dms_status IN ('aus', 'offen', 'gesendet', 'fehler', 'aufgegeben')
        AND ticket_status IN ('aus', 'offen', 'angelegt', 'fehler', 'aufgegeben')),
    CONSTRAINT ad_protokolle_text_check CHECK (konto_id ~ '^[0-9a-f-]{36}$' AND char_length(konto_name) <= 300
        AND char_length(anmeldename) <= 300 AND char_length(personalnummer) <= 50 AND personalnummer !~ '[[:cntrl:]]'
        AND char_length(einheit) <= 500 AND char_length(ticket) <= 50 AND ticket !~ '[[:space:][:cntrl:]]'
        AND char_length(dms_id) <= 100 AND char_length(dms_fehler) <= 500 AND char_length(ticket_fehler) <= 500
        AND char_length(ticket_adresse) <= 300 AND octet_length(inhalt::text) <= 200000)
);
CREATE INDEX ad_protokolle_tenant ON openexclusa.ad_protokolle (tenant_id, erstellt_am DESC);
CREATE INDEX ad_protokolle_konto ON openexclusa.ad_protokolle (tenant_id, konto_id);
CREATE INDEX ad_protokolle_dms ON openexclusa.ad_protokolle (dms_naechster) WHERE dms_status IN ('offen', 'fehler');
CREATE INDEX ad_protokolle_ticket ON openexclusa.ad_protokolle (ticket_naechster) WHERE ticket_status IN ('offen', 'fehler');
ALTER TABLE openexclusa.ad_protokolle ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_protokolle_select ON openexclusa.ad_protokolle FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
GRANT SELECT ON openexclusa.ad_protokolle TO openexclusa_app;

-- Anlegen (Server, nach ausgeführtem Vorgang). Ob DMS und Ticket zu
-- bedienen sind, richtet sich nach der Anbindung des Mandanten jetzt. Ans
-- DMS geht das Protokoll erst nach zehn Minuten: Zeit, um Ticket und
-- Personalnummer nachzutragen oder den Antrag abzuschließen (er kommt dann
-- mit ins Protokoll). p_beantragt: bei Vier-Augen die beantragende Person.
CREATE FUNCTION openexclusa.ad_protokoll_anlegen(p_tenant uuid, p_art text, p_konto text, p_name text, p_login text,
        p_personalnummer text, p_einheit text, p_stichtag date, p_von uuid, p_beantragt uuid, p_inhalt jsonb) RETURNS TABLE(id uuid, nummer bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_anbindungen;
    vname text := '';
    bname text;
    inh jsonb := coalesce(p_inhalt, '{}'::jsonb);
    r record;
BEGIN
    SELECT * INTO a FROM openexclusa.ad_anbindungen x WHERE x.tenant_id = p_tenant;
    IF p_von IS NOT NULL THEN
        SELECT u.display_name INTO vname FROM openexclusa.users u WHERE u.id = p_von;
    END IF;
    -- Aufträge an Dienstleister zu diesem Konto und Anlass seit dem letzten
    -- Protokoll gleicher Art (bei geplanten Vorgängen entstehen sie schon
    -- beim Planen).
    inh := inh || jsonb_build_object('auftraege', coalesce((
        SELECT jsonb_agg(jsonb_build_object('nummer', o.nummer, 'dienstleister', o.dienstleister, 'text', o.text) ORDER BY o.nummer)
          FROM openexclusa.ad_auftraege o
         WHERE o.tenant_id = p_tenant AND o.konto_id = lower(p_konto) AND o.anlass = p_art
           AND o.notiz NOT LIKE 'storniert%'
           AND o.erstellt_am > coalesce((SELECT max(x.erstellt_am) FROM openexclusa.ad_protokolle x
                                          WHERE x.tenant_id = p_tenant AND x.konto_id = lower(p_konto) AND x.art = p_art),
                                         now() - interval '400 days')), '[]'::jsonb));
    IF p_beantragt IS NOT NULL THEN
        SELECT u.display_name INTO bname FROM openexclusa.users u WHERE u.id = p_beantragt;
        inh := inh || jsonb_build_object('vier_augen', jsonb_build_object('beantragt_von', coalesce(bname, ''), 'bestaetigt_von', coalesce(vname, '')));
    END IF;
    INSERT INTO openexclusa.ad_protokolle AS t (tenant_id, art, konto_id, konto_name, anmeldename, personalnummer, einheit, stichtag,
            erstellt_von, erstellt_von_name, inhalt, dms_naechster, dms_status, ticket_status)
    VALUES (p_tenant, p_art, lower(p_konto), left(coalesce(p_name, ''), 300), left(coalesce(p_login, ''), 300),
            left(regexp_replace(coalesce(p_personalnummer, ''), '[[:cntrl:]]', '', 'g'), 50), left(coalesce(p_einheit, ''), 500),
            p_stichtag, p_von, coalesce(vname, ''), inh, now() + interval '10 minutes',
            CASE WHEN a.dms_aktiv AND p_art = ANY (a.dms_arten) THEN 'offen' ELSE 'aus' END,
            CASE WHEN a.ticket_aktiv AND p_art = ANY (a.ticket_arten) THEN 'offen' ELSE 'aus' END)
    RETURNING t.id, t.nummer INTO r;
    PERFORM openexclusa.audit_write(p_tenant, 'ad.protokoll.angelegt',
        jsonb_build_object('protokoll', r.id, 'nummer', r.nummer, 'art', p_art, 'id', lower(p_konto), 'konto', p_name,
            'anmeldename', p_login));
    id := r.id;
    nummer := r.nummer;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_anlegen(uuid, text, text, text, text, text, text, date, uuid, uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_anlegen(uuid, text, text, text, text, text, text, date, uuid, uuid, jsonb) TO openexclusa_dienst;

-- Abgeschlossener Antrag zum Eintritt: an das jüngste Eintrittsprotokoll
-- des Kontos hängen, solange es nicht im DMS liegt.
CREATE FUNCTION openexclusa.ad_protokoll_antrag(p_tenant uuid, p_konto text, p_nummer bigint, p_gestellt uuid, p_entschieden uuid,
        p_antwort text) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    UPDATE openexclusa.ad_protokolle SET inhalt = inhalt || jsonb_build_object('antrag', jsonb_strip_nulls(jsonb_build_object(
            'nummer', p_nummer,
            'gestellt_von', (SELECT u.display_name FROM openexclusa.users u WHERE u.id = p_gestellt),
            'entschieden_von', (SELECT u.display_name FROM openexclusa.users u WHERE u.id = p_entschieden),
            'antwort', nullif(left(coalesce(p_antwort, ''), 1000), ''))))
     WHERE id = (SELECT x.id FROM openexclusa.ad_protokolle x WHERE x.tenant_id = p_tenant AND x.konto_id = lower(p_konto)
                   AND x.art = 'eintritt' AND x.dms_status <> 'gesendet' AND x.erstellt_am > now() - interval '7 days'
                 ORDER BY x.erstellt_am DESC LIMIT 1)
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_antrag(uuid, text, bigint, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_antrag(uuid, text, bigint, uuid, uuid, text) TO openexclusa_dienst;

-- Fällige Übergaben (DMS oder Ticket) holen und kurz sperren.
CREATE FUNCTION openexclusa.ad_protokolle_faellig(p_ziel text, p_limit integer) RETURNS SETOF openexclusa.ad_protokolle
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF p_ziel = 'dms' THEN
        RETURN QUERY UPDATE openexclusa.ad_protokolle p SET dms_naechster = now() + interval '10 minutes'
         WHERE p.id IN (SELECT x.id FROM openexclusa.ad_protokolle x WHERE x.dms_status IN ('offen', 'fehler') AND x.dms_naechster <= now()
                         ORDER BY x.dms_naechster LIMIT least(greatest(p_limit, 1), 20) FOR UPDATE SKIP LOCKED)
        RETURNING p.*;
    ELSIF p_ziel = 'ticket' THEN
        RETURN QUERY UPDATE openexclusa.ad_protokolle p SET ticket_naechster = now() + interval '10 minutes'
         WHERE p.id IN (SELECT x.id FROM openexclusa.ad_protokolle x WHERE x.ticket_status IN ('offen', 'fehler') AND x.ticket_naechster <= now()
                         ORDER BY x.ticket_naechster LIMIT least(greatest(p_limit, 1), 20) FOR UPDATE SKIP LOCKED)
        RETURNING p.*;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokolle_faellig(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokolle_faellig(text, integer) TO openexclusa_dienst;

-- Ergebnis einer Übergabe. Fehler: Wartezeit verdoppelt sich (2, 4, 8 …
-- Minuten, höchstens 6 Stunden); nach 12 Versuchen aufgegeben, bis jemand
-- „erneut senden“ drückt.
CREATE FUNCTION openexclusa.ad_protokoll_ergebnis(p_id uuid, p_ziel text, p_ok boolean, p_fehler text, p_dms_id text,
        p_sha text, p_ticket_nummer bigint, p_ticket_adresse text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    p openexclusa.ad_protokolle;
    n integer;
    warte interval;
BEGIN
    SELECT * INTO p FROM openexclusa.ad_protokolle WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF p_ziel = 'dms' THEN
        n := p.dms_versuche + 1;
        IF p_ok THEN
            UPDATE openexclusa.ad_protokolle SET dms_status = 'gesendet', dms_id = left(coalesce(p_dms_id, ''), 100),
                   dms_pdf_sha256 = coalesce(p_sha, ''), dms_gesendet_am = now(), dms_versuche = n, dms_fehler = '' WHERE id = p_id;
            PERFORM openexclusa.audit_write(p.tenant_id, 'ad.protokoll.dms', jsonb_build_object('protokoll', p.id, 'nummer', p.nummer,
                'dms_id', p_dms_id, 'sha256', p_sha));
        ELSE
            warte := least(interval '1 minute' * power(2, least(n, 9)), interval '6 hours');
            UPDATE openexclusa.ad_protokolle SET dms_status = CASE WHEN n >= 12 THEN 'aufgegeben' ELSE 'fehler' END, dms_versuche = n,
                   dms_fehler = left(coalesce(p_fehler, ''), 500), dms_naechster = now() + warte WHERE id = p_id;
            IF n >= 12 THEN
                PERFORM openexclusa.audit_write(p.tenant_id, 'ad.protokoll.dms_aufgegeben', jsonb_build_object('protokoll', p.id,
                    'nummer', p.nummer, 'fehler', left(coalesce(p_fehler, ''), 500)));
            END IF;
        END IF;
    ELSIF p_ziel = 'ticket' THEN
        n := p.ticket_versuche + 1;
        IF p_ok THEN
            UPDATE openexclusa.ad_protokolle SET ticket_status = 'angelegt', ticket_nummer = p_ticket_nummer,
                   ticket_adresse = left(coalesce(p_ticket_adresse, ''), 300), ticket_versuche = n, ticket_fehler = '',
                   ticket = CASE WHEN ticket = '' THEN coalesce(p_ticket_nummer::text, '') ELSE ticket END WHERE id = p_id;
            PERFORM openexclusa.audit_write(p.tenant_id, 'ad.protokoll.ticket', jsonb_build_object('protokoll', p.id, 'nummer', p.nummer,
                'ticket', p_ticket_nummer));
        ELSE
            warte := least(interval '1 minute' * power(2, least(n, 9)), interval '6 hours');
            UPDATE openexclusa.ad_protokolle SET ticket_status = CASE WHEN n >= 12 THEN 'aufgegeben' ELSE 'fehler' END, ticket_versuche = n,
                   ticket_fehler = left(coalesce(p_fehler, ''), 500), ticket_naechster = now() + warte WHERE id = p_id;
        END IF;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_ergebnis(uuid, text, boolean, text, text, text, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_ergebnis(uuid, text, boolean, text, text, text, bigint, text) TO openexclusa_dienst;

-- Bearbeiten durch Admin oder Verwalter: Ticket-Verweis und Personalnummer,
-- solange das Protokoll noch nicht im DMS liegt.
CREATE FUNCTION openexclusa.ad_protokoll_bearbeiten(p_id uuid, p_ticket text, p_personalnummer text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    p openexclusa.ad_protokolle;
BEGIN
    SELECT * INTO p FROM openexclusa.ad_protokolle WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF coalesce(openexclusa.ad_rolle(p.tenant_id), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p.dms_status = 'gesendet' THEN
        RAISE EXCEPTION 'Das Protokoll liegt schon im DMS und lässt sich nicht mehr ändern.' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_protokolle SET ticket = coalesce(p_ticket, ''), personalnummer = coalesce(p_personalnummer, '') WHERE id = p_id;
    PERFORM openexclusa.audit_write(p.tenant_id, 'ad.protokoll.bearbeitet', jsonb_build_object('protokoll', p.id, 'nummer', p.nummer,
        'ticket', coalesce(p_ticket, ''), 'personalnummer', coalesce(p_personalnummer, '')));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_bearbeiten(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_bearbeiten(uuid, text, text) TO openexclusa_app;

-- Erneut senden (DMS oder Ticket), auch nach „aufgegeben“ oder wenn die
-- Anbindung erst später eingerichtet wurde.
CREATE FUNCTION openexclusa.ad_protokoll_erneut(p_id uuid, p_ziel text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    p openexclusa.ad_protokolle;
BEGIN
    SELECT * INTO p FROM openexclusa.ad_protokolle WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF coalesce(openexclusa.ad_rolle(p.tenant_id), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_ziel = 'dms' THEN
        IF p.dms_status = 'gesendet' THEN
            RAISE EXCEPTION 'Das Protokoll liegt schon im DMS.' USING ERRCODE = '22023';
        END IF;
        UPDATE openexclusa.ad_protokolle SET dms_status = 'offen', dms_versuche = 0, dms_fehler = '', dms_naechster = now() WHERE id = p_id;
    ELSIF p_ziel = 'ticket' THEN
        IF p.ticket_status = 'angelegt' THEN
            RAISE EXCEPTION 'Zum Protokoll gibt es schon ein Ticket.' USING ERRCODE = '22023';
        END IF;
        UPDATE openexclusa.ad_protokolle SET ticket_status = 'offen', ticket_versuche = 0, ticket_fehler = '', ticket_naechster = now()
         WHERE id = p_id;
    ELSE
        RAISE EXCEPTION 'Ungültiges Ziel.' USING ERRCODE = '22023';
    END IF;
    PERFORM openexclusa.audit_write(p.tenant_id, 'ad.protokoll.erneut', jsonb_build_object('protokoll', p.id, 'nummer', p.nummer, 'ziel', p_ziel));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_erneut(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_erneut(uuid, text) TO openexclusa_app;
