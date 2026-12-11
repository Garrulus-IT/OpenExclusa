-- SPDX-License-Identifier: AGPL-3.0-only

-- Befristete Mitgliedschaft: Eine Gruppe wird bis zu einem Tag vergeben; am
-- Tag danach nimmt der Hintergrundlauf sie wieder weg. Das ist ein geplanter
-- Vorgang der neuen Art „gruppe_weg“ mit denselben Regeln wie Austritt und
-- Wechsel: planen nur Admins und Verwalter, ausgeführt im Namen der
-- planenden Person, solange sie Admin oder Verwalter ist, mit allen
-- Prüfungen des Schutzes. Bestehende Vorgänge bleiben, wie sie sind.

ALTER TABLE openexclusa.ad_vorgaenge DROP CONSTRAINT ad_vorgaenge_art_check;
ALTER TABLE openexclusa.ad_vorgaenge ADD CONSTRAINT ad_vorgaenge_art_check CHECK (art IN ('austritt', 'wechsel', 'gruppe_weg'));

-- Eine Befristung nennt ihre Gruppe (objectGUID als Text wie in der API und
-- den DN zur Anzeige) und den letzten Tag der Mitgliedschaft.
ALTER TABLE openexclusa.ad_vorgaenge ADD CONSTRAINT ad_vorgaenge_gruppe_check CHECK (
    art <> 'gruppe_weg' OR (
        coalesce(daten->>'gruppe', '') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND char_length(coalesce(daten->>'gruppe_dn', '')) BETWEEN 1 AND 1000
        AND coalesce(daten->>'bis', '') ~ '^\d{4}-\d{2}-\d{2}$'));

-- Höchstens ein offener Vorgang je Konto und Art, bei Befristungen je Gruppe.
-- Für Austritt und Wechsel bleibt es bei einem, gleich was in den Daten steht.
DROP INDEX openexclusa.ad_vorgaenge_offen;
CREATE UNIQUE INDEX ad_vorgaenge_offen ON openexclusa.ad_vorgaenge (directory_id, konto_guid, art,
        (CASE WHEN art = 'gruppe_weg' THEN coalesce(daten->>'gruppe', '') ELSE '' END))
    WHERE status IN ('geplant', 'laeuft');

-- Viele Befristungen auf einmal sind kein Versehen, das jemand bemerkt:
-- höchstens 5000 offene je Mandant.
CREATE FUNCTION openexclusa.ad_vorgaenge_grenze() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NEW.art = 'gruppe_weg' AND (SELECT count(*) FROM openexclusa.ad_vorgaenge v
                                    WHERE v.tenant_id = NEW.tenant_id AND v.art = 'gruppe_weg' AND v.status IN ('geplant', 'laeuft')) >= 5000 THEN
        RAISE EXCEPTION 'Höchstens 5000 offene Befristungen je Mandant.' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorgaenge_grenze() FROM PUBLIC;
CREATE TRIGGER ad_vorgaenge_grenze BEFORE INSERT ON openexclusa.ad_vorgaenge
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_vorgaenge_grenze();
