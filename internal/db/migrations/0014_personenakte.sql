-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Personenakte: zu einem Konto auf einer Seite, was die anderen Programme
-- über die Person wissen. Gemeinsamer Schlüssel ist die objectGUID. Nichts
-- davon wird hier gespeichert; der Server fragt bei jedem Öffnen nach
-- (Verweise statt Kopien).
--
--   - OpenInventar: Geräte, die die Person hat und hatte (Schlüssel mit
--     „Darf Personen abfragen“). Beim Austritt kommen die noch ausgegebenen
--     Geräte ins Protokoll und ins Ticket.
--   - OpenPforte: Tickets mit Bezug auf die Person (Schlüssel mit
--     „Tickets zu einer Person lesen“). Selbst gemeldete Tickets nicht.
--   - OpenChronik: Anleitungen passend zur Organisationseinheit, ohne
--     Personendaten.
--
-- Die Akte sehen nur Admins und Verwalter; jedes Öffnen steht im Audit-Log
-- (ad.personenakte.angesehen). Löschfrist: Protokolle eines ausgetretenen
-- Kontos verlieren nach akte_frist_monate (Vorgabe 12) Namen, Anmeldename,
-- Personalnummer und Inhalt; Nummer, Vorgang, Stichtag, Einheit und die
-- Nummern in DMS und Ticketsystem bleiben.

ALTER TABLE openexclusa.ad_anbindungen
    ADD COLUMN inventar_aktiv boolean DEFAULT false NOT NULL,
    ADD COLUMN inventar_url text DEFAULT '' NOT NULL,
    ADD COLUMN inventar_ca_pem text DEFAULT '' NOT NULL,
    ADD COLUMN inventar_schluessel_enc bytea,
    ADD COLUMN wiki_aktiv boolean DEFAULT false NOT NULL,
    ADD COLUMN wiki_url text DEFAULT '' NOT NULL,
    ADD COLUMN wiki_mandant text DEFAULT '' NOT NULL,
    ADD COLUMN wiki_suche text DEFAULT '{einheit}' NOT NULL,
    ADD COLUMN wiki_ca_pem text DEFAULT '' NOT NULL,
    ADD COLUMN wiki_schluessel_enc bytea,
    ADD COLUMN akte_frist_monate integer DEFAULT 12 NOT NULL,
    ADD CONSTRAINT ad_anbindungen_akte_check CHECK (
        (inventar_url = '' OR inventar_url ~ '^https://[^\s/?#@]+(/[^\s?#]*)?$') AND char_length(inventar_url) <= 300
        AND (wiki_url = '' OR wiki_url ~ '^https://[^\s/?#@]+(/[^\s?#]*)?$') AND char_length(wiki_url) <= 300
        AND char_length(inventar_ca_pem) <= 20000 AND char_length(wiki_ca_pem) <= 20000
        AND wiki_mandant ~ '^[A-Za-z0-9._-]{0,100}$'
        AND char_length(wiki_suche) BETWEEN 1 AND 200 AND wiki_suche !~ '[[:cntrl:]]'
        AND akte_frist_monate BETWEEN 1 AND 120);
GRANT SELECT (inventar_aktiv, inventar_url, inventar_ca_pem, wiki_aktiv, wiki_url, wiki_mandant, wiki_suche, wiki_ca_pem, akte_frist_monate)
    ON openexclusa.ad_anbindungen TO openexclusa_app;

-- Ob Schlüssel hinterlegt sind (ohne sie zu zeigen), jetzt für alle vier.
DROP FUNCTION openexclusa.ad_anbindung_schluessel_da(uuid);
CREATE FUNCTION openexclusa.ad_anbindung_schluessel_da(p_tenant uuid)
    RETURNS TABLE(dms boolean, ticket boolean, inventar boolean, wiki boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.dms_schluessel_enc IS NOT NULL, a.ticket_schluessel_enc IS NOT NULL, a.inventar_schluessel_enc IS NOT NULL,
           a.wiki_schluessel_enc IS NOT NULL
      FROM openexclusa.ad_anbindungen a
     WHERE a.tenant_id = p_tenant AND p_tenant IN (SELECT openexclusa.admin_tenants())
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_schluessel_da(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung_schluessel_da(uuid) TO openexclusa_app;

-- Speichern wie in 0013, dazu OpenInventar, OpenChronik und Löschfrist.
CREATE FUNCTION openexclusa.ad_anbindung_schluessel_neu(p_neu bytea, p_alt bytea, p_url_alt text, p_url_neu text, p_da boolean)
    RETURNS bytea
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT CASE WHEN p_neu IS NOT NULL THEN nullif(p_neu, ''::bytea)
                WHEN p_da AND p_url_alt IS DISTINCT FROM p_url_neu THEN NULL
                ELSE p_alt END
$$;

DROP FUNCTION openexclusa.ad_anbindung_speichern(uuid, jsonb, bytea, bytea);
CREATE FUNCTION openexclusa.ad_anbindung_speichern(p_tenant uuid, p_daten jsonb, p_dms_schluessel bytea, p_ticket_schluessel bytea,
        p_inventar_schluessel bytea, p_wiki_schluessel bytea)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    alt openexclusa.ad_anbindungen;
    d jsonb := coalesce(p_daten, '{}'::jsonb);
    da boolean;
    was text := 'unverändert';
BEGIN
    IF p_tenant IS NULL OR p_tenant NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO alt FROM openexclusa.ad_anbindungen WHERE tenant_id = p_tenant FOR UPDATE;
    da := alt.tenant_id IS NOT NULL;
    INSERT INTO openexclusa.ad_anbindungen AS a (tenant_id, dms_aktiv, dms_url, dms_repo, dms_quelle, dms_kategorie, dms_felder, dms_arten,
            dms_ca_pem, dms_schluessel_enc, ticket_aktiv, ticket_url, ticket_arten, ticket_prioritaet, ticket_link, ticket_ca_pem,
            ticket_schluessel_enc, inventar_aktiv, inventar_url, inventar_ca_pem, inventar_schluessel_enc, wiki_aktiv, wiki_url,
            wiki_mandant, wiki_suche, wiki_ca_pem, wiki_schluessel_enc, akte_frist_monate, updated_at)
    VALUES (p_tenant, coalesce((d->>'dms_aktiv')::boolean, false), coalesce(d->>'dms_url', ''), coalesce(d->>'dms_repo', ''),
            coalesce(nullif(d->>'dms_quelle', ''), '/openexclusa/protokolle'), coalesce(d->>'dms_kategorie', ''),
            coalesce(d->'dms_felder', '{}'::jsonb),
            coalesce(ARRAY(SELECT jsonb_array_elements_text(d->'dms_arten')), '{}'), coalesce(d->>'dms_ca_pem', ''),
            openexclusa.ad_anbindung_schluessel_neu(p_dms_schluessel, alt.dms_schluessel_enc, alt.dms_url, coalesce(d->>'dms_url', ''), da),
            coalesce((d->>'ticket_aktiv')::boolean, false), coalesce(d->>'ticket_url', ''),
            coalesce(ARRAY(SELECT jsonb_array_elements_text(d->'ticket_arten')), '{}'), coalesce(nullif(d->>'ticket_prioritaet', ''), 'normal'),
            coalesce(d->>'ticket_link', ''), coalesce(d->>'ticket_ca_pem', ''),
            openexclusa.ad_anbindung_schluessel_neu(p_ticket_schluessel, alt.ticket_schluessel_enc, alt.ticket_url, coalesce(d->>'ticket_url', ''), da),
            coalesce((d->>'inventar_aktiv')::boolean, false), coalesce(d->>'inventar_url', ''), coalesce(d->>'inventar_ca_pem', ''),
            openexclusa.ad_anbindung_schluessel_neu(p_inventar_schluessel, alt.inventar_schluessel_enc, alt.inventar_url,
                coalesce(d->>'inventar_url', ''), da),
            coalesce((d->>'wiki_aktiv')::boolean, false), coalesce(d->>'wiki_url', ''), coalesce(d->>'wiki_mandant', ''),
            coalesce(nullif(d->>'wiki_suche', ''), '{einheit}'), coalesce(d->>'wiki_ca_pem', ''),
            openexclusa.ad_anbindung_schluessel_neu(p_wiki_schluessel, alt.wiki_schluessel_enc, alt.wiki_url, coalesce(d->>'wiki_url', ''), da),
            coalesce((d->>'akte_frist_monate')::integer, 12), now())
    ON CONFLICT (tenant_id) DO UPDATE SET dms_aktiv = EXCLUDED.dms_aktiv, dms_url = EXCLUDED.dms_url, dms_repo = EXCLUDED.dms_repo,
        dms_quelle = EXCLUDED.dms_quelle, dms_kategorie = EXCLUDED.dms_kategorie, dms_felder = EXCLUDED.dms_felder,
        dms_arten = EXCLUDED.dms_arten, dms_ca_pem = EXCLUDED.dms_ca_pem, dms_schluessel_enc = EXCLUDED.dms_schluessel_enc,
        ticket_aktiv = EXCLUDED.ticket_aktiv, ticket_url = EXCLUDED.ticket_url, ticket_arten = EXCLUDED.ticket_arten,
        ticket_prioritaet = EXCLUDED.ticket_prioritaet, ticket_link = EXCLUDED.ticket_link, ticket_ca_pem = EXCLUDED.ticket_ca_pem,
        ticket_schluessel_enc = EXCLUDED.ticket_schluessel_enc, inventar_aktiv = EXCLUDED.inventar_aktiv,
        inventar_url = EXCLUDED.inventar_url, inventar_ca_pem = EXCLUDED.inventar_ca_pem,
        inventar_schluessel_enc = EXCLUDED.inventar_schluessel_enc, wiki_aktiv = EXCLUDED.wiki_aktiv, wiki_url = EXCLUDED.wiki_url,
        wiki_mandant = EXCLUDED.wiki_mandant, wiki_suche = EXCLUDED.wiki_suche, wiki_ca_pem = EXCLUDED.wiki_ca_pem,
        wiki_schluessel_enc = EXCLUDED.wiki_schluessel_enc, akte_frist_monate = EXCLUDED.akte_frist_monate, updated_at = now();
    PERFORM openexclusa.audit_write(p_tenant, 'ad.anbindung.geaendert', jsonb_build_object(
        'dms_aktiv', coalesce((d->>'dms_aktiv')::boolean, false), 'dms_url', coalesce(d->>'dms_url', ''),
        'dms_schluessel', CASE WHEN p_dms_schluessel IS NULL THEN was WHEN octet_length(p_dms_schluessel) = 0 THEN 'entfernt' ELSE 'neu' END,
        'ticket_aktiv', coalesce((d->>'ticket_aktiv')::boolean, false), 'ticket_url', coalesce(d->>'ticket_url', ''),
        'ticket_schluessel', CASE WHEN p_ticket_schluessel IS NULL THEN was WHEN octet_length(p_ticket_schluessel) = 0 THEN 'entfernt' ELSE 'neu' END,
        'inventar_aktiv', coalesce((d->>'inventar_aktiv')::boolean, false), 'inventar_url', coalesce(d->>'inventar_url', ''),
        'inventar_schluessel', CASE WHEN p_inventar_schluessel IS NULL THEN was WHEN octet_length(p_inventar_schluessel) = 0 THEN 'entfernt' ELSE 'neu' END,
        'wiki_aktiv', coalesce((d->>'wiki_aktiv')::boolean, false), 'wiki_url', coalesce(d->>'wiki_url', ''),
        'wiki_schluessel', CASE WHEN p_wiki_schluessel IS NULL THEN was WHEN octet_length(p_wiki_schluessel) = 0 THEN 'entfernt' ELSE 'neu' END,
        'akte_frist_monate', coalesce((d->>'akte_frist_monate')::integer, 12)));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_speichern(uuid, jsonb, bytea, bytea, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung_speichern(uuid, jsonb, bytea, bytea, bytea, bytea) TO openexclusa_app;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_schluessel_neu(bytea, bytea, text, text, boolean) FROM PUBLIC;

-- Löschfrist (Hintergrundlauf): Protokolle von Konten, deren Austritt länger
-- als die Frist zurückliegt, verlieren alles Persönliche. Was noch ans DMS
-- oder ans Ticketsystem soll, wartet.
CREATE FUNCTION openexclusa.ad_protokolle_frist() RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r record;
    n integer;
    summe integer := 0;
BEGIN
    FOR r IN
        SELECT p.tenant_id, coalesce(a.akte_frist_monate, 12) AS monate
          FROM (SELECT DISTINCT tenant_id FROM openexclusa.ad_protokolle WHERE NOT (inhalt ? 'anonymisiert')) p
          LEFT JOIN openexclusa.ad_anbindungen a ON a.tenant_id = p.tenant_id
    LOOP
        UPDATE openexclusa.ad_protokolle x
           SET konto_name = '', anmeldename = '', personalnummer = '', erstellt_von_name = '',
               inhalt = jsonb_build_object('anonymisiert', to_char(now(), 'YYYY-MM-DD'),
                                           'mandant', coalesce(x.inhalt->>'mandant', ''))
         WHERE x.tenant_id = r.tenant_id AND NOT (x.inhalt ? 'anonymisiert')
           AND x.dms_status NOT IN ('offen', 'fehler') AND x.ticket_status NOT IN ('offen', 'fehler')
           AND EXISTS (SELECT 1 FROM openexclusa.ad_protokolle e
                        WHERE e.tenant_id = x.tenant_id AND e.konto_id = x.konto_id AND e.art = 'austritt'
                          AND e.stichtag < (now() - make_interval(months => r.monate))::date)
           AND NOT EXISTS (SELECT 1 FROM openexclusa.ad_protokolle e
                            WHERE e.tenant_id = x.tenant_id AND e.konto_id = x.konto_id AND e.art = 'eintritt'
                              AND e.stichtag > (SELECT max(z.stichtag) FROM openexclusa.ad_protokolle z
                                                 WHERE z.tenant_id = x.tenant_id AND z.konto_id = x.konto_id AND z.art = 'austritt'));
        GET DIAGNOSTICS n = ROW_COUNT;
        IF n > 0 THEN
            PERFORM openexclusa.audit_write(r.tenant_id, 'ad.protokoll.anonymisiert', jsonb_build_object('protokolle', n, 'monate', r.monate));
        END IF;
        summe := summe + n;
    END LOOP;
    RETURN summe;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokolle_frist() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokolle_frist() TO openexclusa_dienst;
