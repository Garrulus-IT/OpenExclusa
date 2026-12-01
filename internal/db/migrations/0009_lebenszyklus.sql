-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Lebenszyklus: geplante Vorgänge (Austritt und Wechsel mit Stichtag in der
-- Zukunft), die der Hintergrundlauf am Tag ausführt, und Namensregeln mit
-- Nummernkreis für Anmeldenamen.

CREATE TABLE openexclusa.ad_vorgaenge (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    konto_guid bytea NOT NULL,
    konto_name text NOT NULL,
    art text NOT NULL,
    faellig_am date NOT NULL,
    daten jsonb DEFAULT '{}' NOT NULL,
    status text DEFAULT 'geplant' NOT NULL,
    erstellt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    begonnen_am timestamp with time zone,
    erledigt_am timestamp with time zone,
    ergebnis jsonb DEFAULT '{}' NOT NULL,
    CONSTRAINT ad_vorgaenge_guid_check CHECK (octet_length(konto_guid) = 16),
    CONSTRAINT ad_vorgaenge_name_check CHECK (char_length(konto_name) <= 300 AND konto_name !~ '[[:cntrl:]]'),
    CONSTRAINT ad_vorgaenge_art_check CHECK (art IN ('austritt', 'wechsel')),
    CONSTRAINT ad_vorgaenge_status_check CHECK (status IN ('geplant', 'laeuft', 'erledigt', 'fehler', 'abgebrochen')),
    CONSTRAINT ad_vorgaenge_daten_check CHECK (jsonb_typeof(daten) = 'object' AND octet_length(daten::text) <= 4096)
);
CREATE INDEX ad_vorgaenge_faellig ON openexclusa.ad_vorgaenge (faellig_am) WHERE status IN ('geplant', 'laeuft');
CREATE INDEX ad_vorgaenge_tenant ON openexclusa.ad_vorgaenge (tenant_id, faellig_am);
-- Höchstens ein offener Vorgang je Konto und Art.
CREATE UNIQUE INDEX ad_vorgaenge_offen ON openexclusa.ad_vorgaenge (directory_id, konto_guid, art) WHERE status IN ('geplant', 'laeuft');

ALTER TABLE openexclusa.ad_vorgaenge ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_vorgaenge_select ON openexclusa.ad_vorgaenge FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
CREATE POLICY ad_vorgaenge_insert ON openexclusa.ad_vorgaenge FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
                AND erstellt_von = openexclusa.current_user_id() AND status = 'geplant'
                AND directory_id IN (SELECT a.id FROM openexclusa.ad_anbindung(tenant_id) a));
GRANT SELECT ON openexclusa.ad_vorgaenge TO openexclusa_app;
GRANT INSERT (tenant_id, directory_id, konto_guid, konto_name, art, faellig_am, daten, erstellt_von) ON openexclusa.ad_vorgaenge TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_vorgaenge_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.vorgang.geplant',
            jsonb_build_object('vorgang', NEW.id, 'art', NEW.art, 'konto', NEW.konto_name, 'id', openexclusa.ad_guid_text(NEW.konto_guid),
                               'faellig_am', NEW.faellig_am, 'daten', NEW.daten));
    ELSIF NEW.status = 'abgebrochen' AND OLD.status <> 'abgebrochen' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.vorgang.abgebrochen',
            jsonb_build_object('vorgang', NEW.id, 'art', NEW.art, 'konto', NEW.konto_name, 'id', openexclusa.ad_guid_text(NEW.konto_guid)));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorgaenge_audit() FROM PUBLIC;

-- objectGUID als Text wie in der API (die ersten drei Felder in
-- umgekehrter Bytefolge).
CREATE FUNCTION openexclusa.ad_guid_text(g bytea) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT encode(substring(g from 4 for 1) || substring(g from 3 for 1) || substring(g from 2 for 1) || substring(g from 1 for 1), 'hex') || '-' ||
           encode(substring(g from 6 for 1) || substring(g from 5 for 1), 'hex') || '-' ||
           encode(substring(g from 8 for 1) || substring(g from 7 for 1), 'hex') || '-' ||
           encode(substring(g from 9 for 2), 'hex') || '-' || encode(substring(g from 11 for 6), 'hex')
$$;
CREATE TRIGGER ad_vorgaenge_audit AFTER INSERT OR UPDATE ON openexclusa.ad_vorgaenge
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_vorgaenge_audit();

-- Abbrechen: Admins und Verwalter, nur geplante Vorgänge.
CREATE FUNCTION openexclusa.ad_vorgang_abbrechen(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    t uuid;
BEGIN
    SELECT tenant_id INTO t FROM openexclusa.ad_vorgaenge WHERE id = p_id AND status = 'geplant' FOR UPDATE;
    IF t IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF coalesce(openexclusa.ad_rolle(t), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    UPDATE openexclusa.ad_vorgaenge SET status = 'abgebrochen', erledigt_am = now() WHERE id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorgang_abbrechen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_vorgang_abbrechen(uuid) TO openexclusa_app;

-- Hintergrundlauf (Dienst-Rolle): fällige Vorgänge reservieren. Fällig ist,
-- was am heutigen Tag (Europa/Berlin) oder früher geplant ist; „läuft“ seit
-- mehr als 30 Minuten gilt als abgebrochen und wird erneut versucht (die
-- Schritte sind wiederholbar).
CREATE FUNCTION openexclusa.ad_vorgaenge_holen(p_limit integer) RETURNS TABLE(id uuid, tenant_id uuid, directory_id uuid, konto_guid bytea,
        konto_name text, art text, faellig_am date, daten jsonb, erstellt_von uuid)
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    UPDATE openexclusa.ad_vorgaenge v SET status = 'laeuft', begonnen_am = now()
     WHERE v.id IN (SELECT x.id FROM openexclusa.ad_vorgaenge x
                     WHERE x.faellig_am <= (now() AT TIME ZONE 'Europe/Berlin')::date
                       AND (x.status = 'geplant' OR (x.status = 'laeuft' AND x.begonnen_am < now() - interval '30 minutes'))
                     ORDER BY x.faellig_am LIMIT least(greatest(p_limit, 1), 50) FOR UPDATE SKIP LOCKED)
    RETURNING v.id, v.tenant_id, v.directory_id, v.konto_guid, v.konto_name, v.art, v.faellig_am, v.daten, v.erstellt_von
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorgaenge_holen(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_vorgaenge_holen(integer) TO openexclusa_dienst;

-- Anbindung und Freigaben für einen Vorgang (Dienst-Rolle).
-- berechtigt: Die planende Person ist noch aktiv und hat im Mandanten (oder
-- darüber) noch die Rolle Admin oder Verwalter; sonst läuft der Vorgang nicht.
CREATE FUNCTION openexclusa.ad_vorgang_anbindung(p_vorgang uuid) RETURNS TABLE(url text, ca_pem text, bind_dn text, bind_pass_enc bytea,
        base_dn text, freigaben bytea[], modi text[], berechtigt boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT d.url, coalesce(d.ca_pem, ''), d.bind_dn, d.bind_pass_enc, d.base_dn,
           coalesce((SELECT array_agg(f.object_guid ORDER BY f.dn) FROM openexclusa.ad_freigaben f WHERE f.tenant_id = v.tenant_id AND f.directory_id = d.id), '{}'),
           coalesce((SELECT array_agg(f.modus ORDER BY f.dn) FROM openexclusa.ad_freigaben f WHERE f.tenant_id = v.tenant_id AND f.directory_id = d.id), '{}'),
           EXISTS (SELECT 1 FROM openexclusa.role_assignments r
                     JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
                     JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id AND c.descendant = v.tenant_id
                    WHERE r.user_id = v.erstellt_von AND r.role IN ('admin', 'verwalter'))
      FROM openexclusa.ad_vorgaenge v
      JOIN openexclusa.directories d ON d.id = v.directory_id AND d.tenant_id = v.tenant_id AND d.ad_verwaltung AND d.enabled AND d.kind = 'ldap'
     WHERE v.id = p_vorgang
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorgang_anbindung(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_vorgang_anbindung(uuid) TO openexclusa_dienst;

-- Ergebnis eintragen, mit Audit-Eintrag im Namen der Person, die geplant
-- hat (gekennzeichnet als automatisch).
CREATE FUNCTION openexclusa.ad_vorgang_ergebnis(p_vorgang uuid, p_ok boolean, p_aktion text, p_details jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v openexclusa.ad_vorgaenge;
BEGIN
    SELECT * INTO v FROM openexclusa.ad_vorgaenge WHERE id = p_vorgang FOR UPDATE;
    IF NOT FOUND OR v.status <> 'laeuft' THEN
        RETURN;
    END IF;
    IF p_aktion NOT LIKE 'ad.%' THEN
        RAISE EXCEPTION 'ungültige Aktion' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_vorgaenge SET status = CASE WHEN p_ok THEN 'erledigt' ELSE 'fehler' END, erledigt_am = now(),
           ergebnis = coalesce(p_details, '{}') WHERE id = p_vorgang;
    PERFORM set_config('app.user_id', v.erstellt_von::text, true);
    PERFORM openexclusa.audit_write(v.tenant_id, p_aktion,
        coalesce(p_details, '{}') || jsonb_build_object('vorgang', v.id, 'automatisch', true, 'geplant_am', v.erstellt_am));
    PERFORM set_config('app.user_id', '', true);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorgang_ergebnis(uuid, boolean, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_vorgang_ergebnis(uuid, boolean, text, jsonb) TO openexclusa_dienst;

-- Namensregel je Mandant: Muster mit {vorname}, {nachname}, {v}, {n}, {nr};
-- {nr} zählt aus dem Nummernkreis.
CREATE TABLE openexclusa.ad_namensregel (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    muster text NOT NULL,
    stellen integer DEFAULT 3 NOT NULL,
    naechste_nummer bigint DEFAULT 1 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_namensregel_muster_check CHECK (char_length(muster) BETWEEN 1 AND 60 AND muster ~ '^([a-z0-9._-]|\{(vorname|nachname|v|n|nr)\})+$'),
    CONSTRAINT ad_namensregel_stellen_check CHECK (stellen BETWEEN 1 AND 8),
    CONSTRAINT ad_namensregel_nummer_check CHECK (naechste_nummer BETWEEN 0 AND 99999999)
);
ALTER TABLE openexclusa.ad_namensregel ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_namensregel_select ON openexclusa.ad_namensregel FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
CREATE POLICY ad_namensregel_write ON openexclusa.ad_namensregel FOR ALL TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_namensregel TO openexclusa_app;
GRANT UPDATE (muster, stellen, naechste_nummer, updated_at) ON openexclusa.ad_namensregel TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_namensregel_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.namensregel.entfernt', jsonb_build_object('muster', OLD.muster));
        RETURN OLD;
    END IF;
    IF TG_OP = 'INSERT' OR NEW.muster IS DISTINCT FROM OLD.muster OR NEW.stellen IS DISTINCT FROM OLD.stellen
       OR NEW.naechste_nummer < OLD.naechste_nummer OR NEW.naechste_nummer > OLD.naechste_nummer + 1 THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.namensregel.geaendert',
            jsonb_build_object('muster', NEW.muster, 'stellen', NEW.stellen, 'naechste_nummer', NEW.naechste_nummer));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_namensregel_audit() FROM PUBLIC;
CREATE TRIGGER ad_namensregel_audit_change AFTER INSERT OR UPDATE ON openexclusa.ad_namensregel
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_namensregel_audit();
CREATE TRIGGER ad_namensregel_audit_delete BEFORE DELETE ON openexclusa.ad_namensregel
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_namensregel_audit();

-- Nummer verbraucht (nach dem Anlegen): der Nummernkreis geht nie zurück
-- und springt höchstens um 100 (der Vorschlag überspringt vergebene
-- Anmeldenamen); jeder Sprung um mehr als eins steht im Audit-Log.
CREATE FUNCTION openexclusa.ad_nummer_verbraucht(p_tenant uuid, p_nummer bigint) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF coalesce(openexclusa.ad_rolle(p_tenant), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (SELECT 1 FROM openexclusa.ad_namensregel WHERE tenant_id = p_tenant AND p_nummer > naechste_nummer + 100) THEN
        RAISE EXCEPTION 'Nummer zu weit vorn' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_namensregel SET naechste_nummer = greatest(naechste_nummer, p_nummer + 1), updated_at = now()
     WHERE tenant_id = p_tenant;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_nummer_verbraucht(uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_nummer_verbraucht(uuid, bigint) TO openexclusa_app;
