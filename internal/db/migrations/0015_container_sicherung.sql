-- SPDX-License-Identifier: AGPL-3.0-only

-- Sicherung im Betrieb mit Docker (deploy/docker/compose.yaml).
--
-- Im Container gibt es kein pg_dump: Das Abbild von OpenExclusa enthält nur
-- das Programm. Die Sicherung läuft deshalb im Container der Datenbank, der
-- pg_dump in passender Version mitbringt. Beide sprechen nur über diese zwei
-- Tabellen miteinander:
--
--   * container_sicherung: der Plan aus dem Browser (eine Zeile), dazu das
--     Lebenszeichen der Sicherungsschleife im Datenbank-Container;
--   * container_sicherung_lauf: Aufträge und ihr Ergebnis. OpenExclusa legt
--     Aufträge an („Jetzt sichern“, vor einem Update), die Schleife im
--     Datenbank-Container arbeitet sie ab und trägt Datei, Größe, Prüfsumme
--     oder den Fehler ein. Läufe nach Zeitplan legt die Schleife selbst an.
--
-- Die Schleife arbeitet als Superuser über den Unix-Socket im eigenen
-- Container. Die Rollen von OpenExclusa sehen die Tabellen nur über die
-- Funktionen unten, ändern dürfen nur Betreiber, und jede Änderung steht im
-- Audit-Log. Ohne Docker bleiben die Tabellen leer und unbenutzt.

CREATE TABLE openexclusa.container_sicherung (
    id                    boolean PRIMARY KEY DEFAULT true CHECK (id),
    aktiv                 boolean NOT NULL DEFAULT true,
    uhrzeit               time NOT NULL DEFAULT '02:30',
    aufbewahrung          integer NOT NULL DEFAULT 14 CHECK (aufbewahrung BETWEEN 1 AND 365),
    schluessel_mitsichern boolean NOT NULL DEFAULT true,
    zuletzt_geplant       date,
    lebenszeichen         timestamptz,
    ziel                  text,
    frei_bytes            bigint,
    geaendert             timestamptz NOT NULL DEFAULT now()
);
-- Erster Lauf nach Zeitplan am Tag nach der Installation, nicht sofort.
INSERT INTO openexclusa.container_sicherung (zuletzt_geplant) VALUES (current_date);
ALTER TABLE openexclusa.container_sicherung ENABLE ROW LEVEL SECURITY;

CREATE TABLE openexclusa.container_sicherung_lauf (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    art          text NOT NULL CHECK (art IN ('zeitplan', 'hand', 'vor-update')),
    status       text NOT NULL DEFAULT 'offen' CHECK (status IN ('offen', 'laeuft', 'fertig', 'fehler')),
    angefordert  timestamptz NOT NULL DEFAULT now(),
    begonnen     timestamptz,
    beendet      timestamptz,
    datei        text CHECK (datei ~ '^[A-Za-z0-9._-]{1,120}$'),
    groesse      bigint,
    sha256       text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    schluessel   boolean,
    fehler       text CHECK (length(fehler) <= 2000),
    von_version  text CHECK (length(von_version) <= 40),
    nach_version text CHECK (length(nach_version) <= 40),
    entfernt     timestamptz
);
CREATE INDEX container_sicherung_lauf_offen ON openexclusa.container_sicherung_lauf (id) WHERE status IN ('offen', 'laeuft');
ALTER TABLE openexclusa.container_sicherung_lauf ENABLE ROW LEVEL SECURITY;

-- Plan und Zustand lesen (Betreiber).
CREATE FUNCTION openexclusa.container_sicherung_lesen()
    RETURNS TABLE (aktiv boolean, uhrzeit text, aufbewahrung integer, schluessel_mitsichern boolean,
                   lebenszeichen timestamptz, ziel text, frei_bytes bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT s.aktiv, to_char(s.uhrzeit, 'HH24:MI'), s.aufbewahrung, s.schluessel_mitsichern,
                        s.lebenszeichen, s.ziel, s.frei_bytes
                   FROM openexclusa.container_sicherung s;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.container_sicherung_lesen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.container_sicherung_lesen() TO openexclusa_app;

-- Plan ändern (Betreiber, der Code wird im Server geprüft).
CREATE FUNCTION openexclusa.container_sicherung_setzen(p_aktiv boolean, p_uhrzeit time, p_aufbewahrung integer,
                                                       p_schluessel boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    UPDATE openexclusa.container_sicherung
       SET aktiv = p_aktiv, uhrzeit = p_uhrzeit, aufbewahrung = p_aufbewahrung,
           schluessel_mitsichern = p_schluessel, geaendert = now();
    PERFORM openexclusa.audit_write(NULL, 'installation.sicherung',
        jsonb_build_object('aktiv', p_aktiv, 'uhrzeit', to_char(p_uhrzeit, 'HH24:MI'),
                           'aufbewahrung', p_aufbewahrung, 'schluessel_mitsichern', p_schluessel));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.container_sicherung_setzen(boolean, time, integer, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.container_sicherung_setzen(boolean, time, integer, boolean) TO openexclusa_app;

-- „Jetzt sichern“: legt einen Auftrag an, außer es wartet oder läuft schon einer.
CREATE FUNCTION openexclusa.container_sicherung_anfordern() RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v_id bigint;
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    SELECT id INTO v_id FROM openexclusa.container_sicherung_lauf WHERE status IN ('offen', 'laeuft') ORDER BY id LIMIT 1;
    IF v_id IS NOT NULL THEN
        RETURN v_id;
    END IF;
    INSERT INTO openexclusa.container_sicherung_lauf (art) VALUES ('hand') RETURNING id INTO v_id;
    PERFORM openexclusa.audit_write(NULL, 'installation.sicherung_angefordert', jsonb_build_object('lauf', v_id));
    RETURN v_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.container_sicherung_anfordern() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.container_sicherung_anfordern() TO openexclusa_app;

-- Die letzten Läufe (Betreiber), neueste zuerst.
CREATE FUNCTION openexclusa.container_sicherung_laeufe(p_anzahl integer)
    RETURNS TABLE (id bigint, art text, status text, angefordert timestamptz, beendet timestamptz, datei text,
                   groesse bigint, sha256 text, schluessel boolean, fehler text, von_version text,
                   nach_version text, entfernt timestamptz)
    LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT l.id, l.art, l.status, l.angefordert, l.beendet, l.datei, l.groesse, l.sha256, l.schluessel,
                        l.fehler, l.von_version, l.nach_version, l.entfernt
                   FROM openexclusa.container_sicherung_lauf l
                  ORDER BY l.id DESC LIMIT least(greatest(p_anzahl, 1), 200);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.container_sicherung_laeufe(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.container_sicherung_laeufe(integer) TO openexclusa_app;
