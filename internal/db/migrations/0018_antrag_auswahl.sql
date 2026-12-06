-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Eintritt ohne Mitteilung (Formular „Eintritt melden“): Die Leitung kreuzt
-- an, was ihre Einheiten vergeben (Katalog und Funktionspostfächer), statt
-- Zugriffe als Freitext zu beschreiben, und wählt „Rechte wie bei“ aus dem
-- Verzeichnis. Die IT entscheidet über jede Position wie bei einer
-- Eintrittsmeldung.

-- Was die angemeldete Person in einem neuen Eintritt ankreuzen darf: IT alles
-- des Mandanten, eine Leitung alles unter den Einheiten, die sie heute
-- leitet. Gruppen nennt die Funktion für den Server, nicht für die Oberfläche.
CREATE FUNCTION openexclusa.ad_angebot_eigen(p_tenant uuid)
    RETURNS TABLE(id uuid, herkunft text, art text, name text, beschreibung text, einheit_dn text, gruppe_guid bytea, gruppe_dn text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    it boolean := openexclusa.ad_ist_it(p_tenant);
    basen text[] := '{}';
BEGIN
    IF NOT it THEN
        IF p_tenant NOT IN (SELECT openexclusa.tenants_with_role(ARRAY['antrag'])) THEN
            RETURN;
        END IF;
        SELECT coalesce(array_agg(l.dn), '{}') INTO basen FROM openexclusa.ad_leitungen l
         WHERE l.tenant_id = p_tenant AND l.user_id = openexclusa.current_user_id()
           AND l.gueltig_ab <= openexclusa.heute() AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute());
        IF cardinality(basen) = 0 THEN
            RETURN;
        END IF;
    END IF;
    RETURN QUERY
        SELECT k.id, 'katalog'::text, k.art, k.name, k.beschreibung, k.einheit_dn, k.gruppe_guid, k.gruppe_dn
          FROM openexclusa.ad_katalog k
         WHERE k.tenant_id = p_tenant AND k.aktiv
           AND (it OR EXISTS (SELECT 1 FROM unnest(basen) b WHERE openexclusa.dn_unter(k.einheit_dn, b)))
        UNION ALL
        SELECT p.id, 'postfach'::text, 'postfach'::text, p.name, p.adresse, p.einheit_dn, p.gruppe_guid, p.gruppe_dn
          FROM openexclusa.ad_postfaecher p
         WHERE p.tenant_id = p_tenant AND p.einheit_dn <> ''
           AND (it OR EXISTS (SELECT 1 FROM unnest(basen) b WHERE openexclusa.dn_unter(p.einheit_dn, b)))
        ORDER BY 3, 4;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_angebot_eigen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_angebot_eigen(uuid) TO openexclusa_app;

-- Die angekreuzten Einträge eines eben gestellten Eintritts als Positionen
-- ablegen. Nur die Person, die ihn gestellt hat, nur einmal, nur solange er
-- offen ist, und nur, was ad_angebot_eigen ihr anbietet.
CREATE FUNCTION openexclusa.ad_antrag_auswahl(p_antrag uuid, p_ids jsonb) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege;
    x text;
    o record;
    n integer := 0;
BEGIN
    SELECT * INTO a FROM openexclusa.ad_antraege WHERE id = p_antrag FOR UPDATE;
    IF a.id IS NULL OR a.erstellt_von IS DISTINCT FROM openexclusa.current_user_id() OR a.mitteilung_id IS NOT NULL
       OR a.art <> 'eintritt' OR a.status <> 'offen' THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF jsonb_typeof(p_ids) IS DISTINCT FROM 'array' OR jsonb_array_length(p_ids) > 200
       OR EXISTS (SELECT 1 FROM openexclusa.ad_antrag_positionen WHERE antrag_id = p_antrag) THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    FOR x IN SELECT DISTINCT e FROM jsonb_array_elements_text(p_ids) e LOOP
        SELECT * INTO o FROM openexclusa.ad_angebot_eigen(a.tenant_id) g WHERE g.id::text = x;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Diese Berechtigung lässt sich hier nicht wählen.' USING ERRCODE = '22023';
        END IF;
        n := n + 1;
        INSERT INTO openexclusa.ad_antrag_positionen (antrag_id, herkunft, eintrag_id, name, art, gruppe_guid, gruppe_dn, reihe)
        VALUES (p_antrag, o.herkunft, o.id, left(o.name, 100), left(o.art, 20), o.gruppe_guid, coalesce(o.gruppe_dn, ''), n);
    END LOOP;
    RETURN n;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_auswahl(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_auswahl(uuid, jsonb) TO openexclusa_app;

-- Verzeichnisanbindung für eine Leitung, damit der Server unter ihren
-- Einheiten nach Kolleginnen und Kollegen suchen kann („Rechte wie bei“).
-- Die Leitung selbst sieht die Anbindung nie; das Passwort bleibt versiegelt.
CREATE FUNCTION openexclusa.ad_anbindung_leitung(p_tenant uuid)
    RETURNS TABLE(id uuid, tenant_id uuid, url text, ca_pem text, bind_dn text, bind_pass_enc bytea, base_dn text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF p_tenant NOT IN (SELECT openexclusa.tenants_with_role(ARRAY['antrag']))
       OR NOT EXISTS (SELECT 1 FROM openexclusa.ad_leitungen l
                       WHERE l.tenant_id = p_tenant AND l.user_id = openexclusa.current_user_id()
                         AND l.gueltig_ab <= openexclusa.heute() AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute())) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT d.id, d.tenant_id, d.url, d.ca_pem, d.bind_dn, d.bind_pass_enc, d.base_dn
      FROM openexclusa.directories d
     WHERE d.tenant_id = p_tenant AND d.ad_verwaltung AND d.enabled AND d.kind = 'ldap';
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_anbindung_leitung(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_anbindung_leitung(uuid) TO openexclusa_app;
