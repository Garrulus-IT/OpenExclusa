-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Eintrittsmeldung: HR (neue Rolle „personal“) meldet einen
-- Eintritt, OpenExclusa ordnet ihn über die Struktur der zuständigen Leitung zu,
-- die Leitung beantragt Berechtigungen, die IT nimmt ausdrücklich an und legt
-- erst dann das Konto an. Eingang (Mitteilung) und Antrag sind zwei Tabellen:
-- Eingehendes ist unsicher, hat andere Leser und eine kürzere Löschfrist.
--
-- Übergänge laufen nur über Funktionen mit eigener Prüfung; die Anwendung
-- schreibt die neuen Tabellen nie direkt.

-- ---------------------------------------------------------------------------
-- Rolle HR

ALTER TABLE openexclusa.role_assignments DROP CONSTRAINT role_assignments_role_check;
ALTER TABLE openexclusa.role_assignments ADD CONSTRAINT role_assignments_role_check
    CHECK (role = ANY (ARRAY['admin'::text, 'verwalter'::text, 'leser'::text, 'personal'::text, 'antrag'::text]));
ALTER TABLE openexclusa.directory_groups DROP CONSTRAINT directory_groups_check;
ALTER TABLE openexclusa.directory_groups ADD CONSTRAINT directory_groups_check
    CHECK (target_kind = 'tenant_role'::text AND role = ANY (ARRAY['admin'::text, 'verwalter'::text, 'leser'::text, 'personal'::text, 'antrag'::text]));

CREATE OR REPLACE FUNCTION openexclusa.visible_tenants() RETURNS SETOF uuid
    LANGUAGE sql STABLE
    AS $$
    SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser', 'personal', 'antrag'])
$$;

CREATE OR REPLACE FUNCTION openexclusa.my_tenant_roles() RETURNS TABLE(tenant_id uuid, role text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT c.descendant,
           (array_agg(r.role ORDER BY CASE r.role WHEN 'admin' THEN 1 WHEN 'verwalter' THEN 2 WHEN 'leser' THEN 3
                                                  WHEN 'personal' THEN 4 ELSE 5 END))[1]
      FROM openexclusa.role_assignments r
      JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
      JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id
     WHERE r.user_id = openexclusa.current_user_id()
     GROUP BY c.descendant
$$;

-- Abgleich mit dem Verzeichnis: dieselbe Rangfolge (admin, verwalter, leser,
-- personal, antrag); sonst unverändert gegenüber 0001.
CREATE OR REPLACE FUNCTION openexclusa.directory_user_sync(p_directory uuid, p_external text, p_email text, p_name text, p_groups text[], p_active boolean) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    d openexclusa.directories;
    v_user uuid;
    v_disabled boolean;
    v_roles jsonb;
    v_old jsonb;
    v_new jsonb;
    v_any boolean;
BEGIN
    IF openexclusa.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Der Abgleich läuft ohne Benutzerkontext.' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO d FROM openexclusa.directories WHERE id = p_directory;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Anbindung unbekannt' USING ERRCODE = '42501';
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object('tenant', t, 'role', r) ORDER BY t), '[]'::jsonb) INTO v_roles FROM (
        SELECT h.target_tenant AS t,
               (array_agg(h.role ORDER BY CASE h.role WHEN 'admin' THEN 1 WHEN 'verwalter' THEN 2 WHEN 'leser' THEN 3
                                                     WHEN 'personal' THEN 4 ELSE 5 END))[1] AS r
          FROM (SELECT g.* FROM openexclusa.directory_groups g WHERE g.directory_id = p_directory AND lower(g.group_dn) = ANY (SELECT lower(x) FROM unnest(p_groups) x)) h WHERE h.target_kind = 'tenant_role' GROUP BY h.target_tenant) s;
    v_any := v_roles <> '[]'::jsonb;

    SELECT id, disabled INTO v_user, v_disabled FROM openexclusa.users WHERE directory_id = p_directory AND external_id = p_external;
    IF v_user IS NULL THEN
        IF NOT p_active OR NOT v_any THEN
            RETURN NULL;
        END IF;
        UPDATE openexclusa.users SET directory_id = p_directory, external_id = p_external, auth_source = d.kind
         WHERE email = lower(p_email) AND directory_id IS NULL AND auth_source IN ('ldap', 'oidc')
           AND password_hash IS NULL AND tenant_id = d.tenant_id
        RETURNING id, disabled INTO v_user, v_disabled;
    END IF;
    IF v_user IS NULL THEN
        IF EXISTS (SELECT 1 FROM openexclusa.users WHERE email = lower(p_email)) THEN
            RAISE EXCEPTION 'Es gibt schon ein Konto mit dieser Adresse.' USING ERRCODE = '23505';
        END IF;
        INSERT INTO openexclusa.users (tenant_id, email, display_name, password_hash, directory_id, external_id, auth_source, synced_at)
        VALUES (d.tenant_id, lower(p_email), left(coalesce(nullif(btrim(p_name), ''), lower(p_email)), 100), NULL, p_directory,
                p_external, d.kind, now())
        RETURNING id INTO v_user;
        v_disabled := false;
        PERFORM openexclusa.audit_write(d.tenant_id, 'verzeichnis.konto_angelegt',
            jsonb_build_object('konto', lower(p_email), 'anbindung', d.name));
    ELSE
        UPDATE openexclusa.users SET email = lower(p_email),
               display_name = left(coalesce(nullif(btrim(p_name), ''), display_name), 100), synced_at = now()
         WHERE id = v_user;
    END IF;

    SELECT jsonb_build_object(
        'rollen', coalesce((SELECT jsonb_agg(jsonb_build_object('tenant', tenant_id, 'role', role) ORDER BY tenant_id)
                              FROM openexclusa.role_assignments WHERE user_id = v_user AND source = 'verzeichnis'), '[]'::jsonb))
      INTO v_old;
    v_new := jsonb_build_object('rollen', v_roles);
    IF v_old IS DISTINCT FROM v_new THEN
        DELETE FROM openexclusa.role_assignments WHERE user_id = v_user AND source = 'verzeichnis';
        INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role, source)
        SELECT v_user, (e->>'tenant')::uuid, e->>'role', 'verzeichnis' FROM jsonb_array_elements(v_roles) e
        ON CONFLICT (user_id, tenant_id) DO UPDATE SET role = EXCLUDED.role, source = 'verzeichnis';
        PERFORM openexclusa.audit_write(d.tenant_id, 'verzeichnis.rechte',
            jsonb_build_object('konto', lower(p_email), 'vorher', v_old, 'nachher', v_new));
    END IF;

    IF NOT p_active OR NOT v_any THEN
        IF NOT v_disabled THEN
            UPDATE openexclusa.users SET disabled = true, directory_disabled = true WHERE id = v_user;
            DELETE FROM openexclusa.sessions WHERE user_id = v_user;
            PERFORM openexclusa.audit_write(d.tenant_id, 'verzeichnis.konto_gesperrt', jsonb_build_object('konto', lower(p_email),
                'grund', CASE WHEN NOT p_active THEN 'im Verzeichnis gesperrt oder entfernt' ELSE 'keine passende Gruppe' END));
        END IF;
        RETURN v_user;
    END IF;
    UPDATE openexclusa.users SET disabled = false, directory_disabled = false WHERE id = v_user AND directory_disabled;
    RETURN v_user;
END
$$;

-- ---------------------------------------------------------------------------
-- Distinguished Names: zerlegen, vergleichen, „liegt unter“ (wie ad.IsUnder:
-- ohne Groß/Klein, maskierte Kommas `\,` gehören zum Wert).

CREATE FUNCTION openexclusa.dn_teile(p_dn text) RETURNS text[]
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT coalesce(array_agg(lower(regexp_replace(btrim(x), '\s*=\s*', '=')) ORDER BY n), '{}')
      FROM regexp_split_to_table(coalesce(p_dn, ''), '(?<!\\),') WITH ORDINALITY AS t(x, n)
     WHERE btrim(x) <> ''
$$;

CREATE FUNCTION openexclusa.dn_norm(p_dn text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$ SELECT array_to_string(openexclusa.dn_teile(p_dn), ',') $$;

-- p_dn liegt unter p_basis oder ist gleich.
CREATE FUNCTION openexclusa.dn_unter(p_dn text, p_basis text) RETURNS boolean
    LANGUAGE plpgsql IMMUTABLE
    AS $$
DECLARE
    d text[] := openexclusa.dn_teile(p_dn);
    b text[] := openexclusa.dn_teile(p_basis);
    nd int := cardinality(d);
    nb int := cardinality(b);
BEGIN
    IF nb = 0 OR nd < nb OR position('=' IN p_basis) = 0 THEN
        RETURN false;
    END IF;
    RETURN d[nd - nb + 1:nd] = b;
END
$$;
GRANT EXECUTE ON FUNCTION openexclusa.dn_teile(text), openexclusa.dn_norm(text), openexclusa.dn_unter(text, text) TO openexclusa_app;

-- objectGUID in der Schreibweise von ad.GUIDString (gemischte Bytefolge) und zurück.
CREATE FUNCTION openexclusa.guid_text(b bytea) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE WHEN octet_length(b) = 16 THEN
        encode(substring(b from 4 for 1) || substring(b from 3 for 1) || substring(b from 2 for 1) || substring(b from 1 for 1), 'hex')
        || '-' || encode(substring(b from 6 for 1) || substring(b from 5 for 1), 'hex')
        || '-' || encode(substring(b from 8 for 1) || substring(b from 7 for 1), 'hex')
        || '-' || encode(substring(b from 9 for 2), 'hex') || '-' || encode(substring(b from 11 for 6), 'hex') END
$$;

CREATE FUNCTION openexclusa.guid_bytes(t text) RETURNS bytea
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE WHEN lower(t) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        decode(substr(lower(t), 7, 2) || substr(lower(t), 5, 2) || substr(lower(t), 3, 2) || substr(lower(t), 1, 2)
            || substr(lower(t), 12, 2) || substr(lower(t), 10, 2) || substr(lower(t), 17, 2) || substr(lower(t), 15, 2)
            || substr(lower(t), 20, 4) || substr(lower(t), 25, 12), 'hex') END
$$;
GRANT EXECUTE ON FUNCTION openexclusa.guid_text(bytea), openexclusa.guid_bytes(text) TO openexclusa_app;

CREATE FUNCTION openexclusa.heute() RETURNS date
    LANGUAGE sql STABLE
    AS $$ SELECT (now() AT TIME ZONE 'Europe/Berlin')::date $$;

-- ---------------------------------------------------------------------------
-- Einstellungen je Mandant (sonst die des nächsthöheren, sonst Vorgaben)

CREATE TABLE openexclusa.ad_mitteilung_einstellungen (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    pruefung_durch_it boolean DEFAULT false NOT NULL,
    eintritt_ohne_mitteilung boolean DEFAULT true NOT NULL,
    frist_tage integer DEFAULT 5 NOT NULL,
    vorlauf_tage integer DEFAULT 7 NOT NULL,
    erinnerung_tage integer DEFAULT 3 NOT NULL,
    eskalation boolean DEFAULT true NOT NULL,
    frist_mitteilung_tage integer DEFAULT 90 NOT NULL,
    frist_verworfen_tage integer DEFAULT 30 NOT NULL,
    frist_antrag_monate integer DEFAULT 12 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_mitteilung_einstellungen_check CHECK (frist_tage BETWEEN 1 AND 30 AND vorlauf_tage BETWEEN 0 AND 60
        AND erinnerung_tage BETWEEN 1 AND 14 AND frist_mitteilung_tage BETWEEN 7 AND 730
        AND frist_verworfen_tage BETWEEN 1 AND 365 AND frist_antrag_monate BETWEEN 1 AND 120)
);
ALTER TABLE openexclusa.ad_mitteilung_einstellungen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_mitteilung_einstellungen_select ON openexclusa.ad_mitteilung_einstellungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY ad_mitteilung_einstellungen_insert ON openexclusa.ad_mitteilung_einstellungen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_mitteilung_einstellungen_update ON openexclusa.ad_mitteilung_einstellungen FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, UPDATE ON openexclusa.ad_mitteilung_einstellungen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_mitteilung_einstellungen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.audit_write(NEW.tenant_id, 'mitteilung.einstellungen',
        to_jsonb(NEW) - 'tenant_id' - 'updated_at');
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_einstellungen_audit() FROM PUBLIC;
CREATE TRIGGER ad_mitteilung_einstellungen_audit AFTER INSERT OR UPDATE ON openexclusa.ad_mitteilung_einstellungen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_mitteilung_einstellungen_audit();

-- Wirksame Einstellungen (ohne Rechteprüfung, nur intern und für die Dienst-Rolle).
CREATE FUNCTION openexclusa.ad_mitteilung_einstellung(p_tenant uuid) RETURNS openexclusa.ad_mitteilung_einstellungen
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    e openexclusa.ad_mitteilung_einstellungen;
BEGIN
    SELECT s.* INTO e FROM openexclusa.ad_mitteilung_einstellungen s
      JOIN openexclusa.tenant_closure c ON c.ancestor = s.tenant_id AND c.descendant = p_tenant
     ORDER BY c.depth LIMIT 1;
    IF NOT FOUND THEN
        e.tenant_id := p_tenant;
        e.pruefung_durch_it := false; e.eintritt_ohne_mitteilung := true; e.frist_tage := 5; e.vorlauf_tage := 7;
        e.erinnerung_tage := 3; e.eskalation := true; e.frist_mitteilung_tage := 90; e.frist_verworfen_tage := 30;
        e.frist_antrag_monate := 12;
    END IF;
    RETURN e;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_einstellung(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_einstellung(uuid) TO openexclusa_app, openexclusa_dienst;

-- ---------------------------------------------------------------------------
-- Mitteilungen

CREATE TABLE openexclusa.ad_mitteilungen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    nummer bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    art text DEFAULT 'eintritt' NOT NULL,
    quelle text DEFAULT 'maske' NOT NULL,
    quelle_vermerk text DEFAULT '' NOT NULL,
    status text DEFAULT 'zu_klaeren' NOT NULL,
    daten jsonb NOT NULL,
    directory_id uuid REFERENCES openexclusa.directories (id) ON DELETE SET NULL,
    ou_guid bytea,
    ou_dn text DEFAULT '' NOT NULL,
    klaerung text DEFAULT '' NOT NULL,
    klaerung_text text DEFAULT '' NOT NULL,
    dublette_von uuid,
    erstellt_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    bearbeitet_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    bearbeitet_am timestamp with time zone,
    abgeschlossen_am timestamp with time zone,
    anonymisiert_am timestamp with time zone,
    CONSTRAINT ad_mitteilungen_art_check CHECK (art = 'eintritt'),
    CONSTRAINT ad_mitteilungen_quelle_check CHECK (quelle IN ('maske', 'import', 'postfach', 'api')),
    CONSTRAINT ad_mitteilungen_vermerk_check CHECK (char_length(quelle_vermerk) <= 200 AND quelle_vermerk !~ '[[:cntrl:]]'),
    CONSTRAINT ad_mitteilungen_status_check CHECK (status IN ('zu_klaeren', 'zugeordnet', 'verworfen', 'storniert')),
    CONSTRAINT ad_mitteilungen_daten_check CHECK (jsonb_typeof(daten) = 'object' AND octet_length(daten::text) <= 4096),
    CONSTRAINT ad_mitteilungen_ou_check CHECK ((ou_guid IS NULL OR octet_length(ou_guid) = 16) AND char_length(ou_dn) <= 1000
        AND ou_dn !~ '[[:cntrl:]]'),
    CONSTRAINT ad_mitteilungen_klaerung_check CHECK (klaerung IN ('', 'einheit_unbekannt', 'keine_leitung', 'dublette', 'pruefung',
        'zurueck_von_leitung') AND char_length(klaerung_text) <= 1000)
);
CREATE INDEX ad_mitteilungen_tenant ON openexclusa.ad_mitteilungen (tenant_id, status, erstellt_am);

ALTER TABLE openexclusa.ad_mitteilungen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_mitteilungen_select ON openexclusa.ad_mitteilungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'personal'])));
GRANT SELECT ON openexclusa.ad_mitteilungen TO openexclusa_app;

-- Ohne Personalnummer und Namen im Audit: Nummern und Einheit genügen.
CREATE FUNCTION openexclusa.ad_mitteilungen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    felder text[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'mitteilung.erfasst',
            jsonb_build_object('mitteilung', NEW.id, 'nummer', NEW.nummer, 'quelle', NEW.quelle, 'einheit', NEW.ou_dn));
        RETURN NEW;
    END IF;
    IF NEW.anonymisiert_am IS NOT NULL AND OLD.anonymisiert_am IS NULL THEN
        RETURN NEW;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status OR NEW.klaerung IS DISTINCT FROM OLD.klaerung THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'mitteilung.' || NEW.status,
            jsonb_strip_nulls(jsonb_build_object('mitteilung', NEW.id, 'nummer', NEW.nummer, 'einheit', NEW.ou_dn,
                'grund', nullif(NEW.klaerung, ''))));
    END IF;
    IF NEW.daten IS DISTINCT FROM OLD.daten THEN
        SELECT coalesce(array_agg(k ORDER BY k), '{}') INTO felder FROM (
            SELECT k FROM jsonb_object_keys(NEW.daten || OLD.daten) k
             WHERE NEW.daten->k IS DISTINCT FROM OLD.daten->k) x;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'mitteilung.berichtigt',
            jsonb_build_object('mitteilung', NEW.id, 'nummer', NEW.nummer, 'felder', to_jsonb(felder)));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilungen_audit() FROM PUBLIC;
CREATE TRIGGER ad_mitteilungen_audit AFTER INSERT OR UPDATE ON openexclusa.ad_mitteilungen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_mitteilungen_audit();

-- ---------------------------------------------------------------------------
-- Anträge erweitern

ALTER TABLE openexclusa.ad_antraege
    ADD COLUMN mitteilung_id uuid REFERENCES openexclusa.ad_mitteilungen (id) ON DELETE SET NULL,
    ADD COLUMN directory_id uuid REFERENCES openexclusa.directories (id) ON DELETE SET NULL,
    ADD COLUMN ou_guid bytea,
    ADD COLUMN ou_dn text DEFAULT '' NOT NULL,
    ADD COLUMN zustaendig_ou_guid bytea,
    ADD COLUMN zustaendig_ou_dn text DEFAULT '' NOT NULL,
    ADD COLUMN zustaendig_user uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    ADD COLUMN eingereicht_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    ADD COLUMN eingereicht_am timestamp with time zone,
    ADD COLUMN angenommen_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    ADD COLUMN angenommen_am timestamp with time zone,
    ADD COLUMN faellig_am date,
    ADD COLUMN erinnerungen integer DEFAULT 0 NOT NULL,
    ADD COLUMN erinnert_am timestamp with time zone,
    ADD COLUMN stufe integer DEFAULT 0 NOT NULL,
    ADD COLUMN anonymisiert_am timestamp with time zone;
ALTER TABLE openexclusa.ad_antraege DROP CONSTRAINT ad_antraege_status_check;
ALTER TABLE openexclusa.ad_antraege ADD CONSTRAINT ad_antraege_status_check
    CHECK (status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen', 'erledigt', 'abgelehnt', 'zurueckgezogen'));
ALTER TABLE openexclusa.ad_antraege ADD CONSTRAINT ad_antraege_ou_check
    CHECK ((ou_guid IS NULL OR octet_length(ou_guid) = 16) AND (zustaendig_ou_guid IS NULL OR octet_length(zustaendig_ou_guid) = 16)
           AND char_length(ou_dn) <= 1000 AND char_length(zustaendig_ou_dn) <= 1000);
CREATE UNIQUE INDEX ad_antraege_mitteilung_laufend ON openexclusa.ad_antraege (mitteilung_id)
    WHERE mitteilung_id IS NOT NULL AND status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen');
CREATE INDEX ad_antraege_faellig ON openexclusa.ad_antraege (faellig_am) WHERE status = 'bei_leitung';

-- Alte Anträge: Einheit aus dem Inhalt nachtragen, wo vorhanden.
UPDATE openexclusa.ad_antraege SET ou_dn = left(daten->>'ou', 1000)
 WHERE daten ? 'ou' AND char_length(daten->>'ou') BETWEEN 3 AND 1000 AND daten->>'ou' !~ '[[:cntrl:]]';
UPDATE openexclusa.ad_antraege SET ou_guid = openexclusa.guid_bytes(daten->>'ou_id')
 WHERE openexclusa.guid_bytes(daten->>'ou_id') IS NOT NULL;

-- Darf die angemeldete Person an einem Antrag handeln? Jede heute gültige
-- Leitung der Einheit der neuen Person oder einer Einheit darüber; die von der
-- IT benannte Person; eine Leitung der zuständigen Ebene, die erst zum ersten
-- Arbeitstag beginnt (dann gab es heute keine).
CREATE FUNCTION openexclusa.ad_darf_handeln(p_tenant uuid, p_ou_dn text, p_zustaendig_dn text, p_person uuid, p_beginn text)
    RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT coalesce(p_tenant IN (SELECT openexclusa.visible_tenants())
       AND (coalesce(p_person = openexclusa.current_user_id(), false)
            OR EXISTS (SELECT 1 FROM openexclusa.ad_leitungen l
                        WHERE l.tenant_id = p_tenant AND l.user_id = openexclusa.current_user_id()
                          AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute())
                          AND ((l.gueltig_ab <= openexclusa.heute() AND p_ou_dn <> '' AND openexclusa.dn_unter(p_ou_dn, l.dn))
                               OR (p_zustaendig_dn <> '' AND openexclusa.dn_norm(l.dn) = openexclusa.dn_norm(p_zustaendig_dn)
                                   AND p_beginn ~ '^\d{4}-\d{2}-\d{2}$' AND l.gueltig_ab <= p_beginn::date)))), false)
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_darf_handeln(uuid, text, text, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_darf_handeln(uuid, text, text, uuid, text) TO openexclusa_app;

-- Lesen: IT alles im Mandanten; eigene Anträge ohne Mitteilung; sonst nur,
-- wer handeln darf. HR liest Anträge nicht.
DROP POLICY ad_antraege_select ON openexclusa.ad_antraege;
CREATE POLICY ad_antraege_select ON openexclusa.ad_antraege FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR (mitteilung_id IS NULL AND erstellt_von = openexclusa.current_user_id() AND tenant_id IN (SELECT openexclusa.visible_tenants()))
           OR (mitteilung_id IS NOT NULL AND openexclusa.ad_darf_handeln(tenant_id, ou_dn, zustaendig_ou_dn, zustaendig_user, daten->>'beginn')));

-- Zuständige Ebene: von der Einheit aufwärts die erste, die heute eine
-- Leitung mit aktivem Konto und Rolle im Mandanten hat; sonst die erste mit
-- einer Leitung zum ersten Arbeitstag. p_ab_oberhalb: erst über dieser Einheit
-- suchen (Weitergabe nach oben).
CREATE FUNCTION openexclusa.ad_leitung_ebene(p_tenant uuid, p_dn text, p_beginn date, p_ab_oberhalb boolean DEFAULT false)
    RETURNS TABLE(dn text, ou_guid bytea)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    teile text[] := openexclusa.dn_teile(p_dn);
    n int := cardinality(teile);
    i int;
    kandidat text;
    tag date;
BEGIN
    FOREACH tag IN ARRAY ARRAY[openexclusa.heute(), coalesce(p_beginn, openexclusa.heute())] LOOP
        FOR i IN (CASE WHEN p_ab_oberhalb THEN 2 ELSE 1 END)..n LOOP
            kandidat := array_to_string(teile[i:n], ',');
            EXIT WHEN position('ou=' IN kandidat) = 0;
            RETURN QUERY SELECT l.dn, l.ou_guid FROM openexclusa.ad_leitungen l
                JOIN openexclusa.users u ON u.id = l.user_id AND NOT u.disabled
               WHERE l.tenant_id = p_tenant AND openexclusa.dn_norm(l.dn) = kandidat
                 AND l.gueltig_ab <= tag AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= tag)
                 AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute())
                 AND openexclusa.person_in_tenant(l.user_id, p_tenant)
               LIMIT 1;
            IF FOUND THEN
                RETURN;
            END IF;
        END LOOP;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_leitung_ebene(uuid, text, date, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_leitung_ebene(uuid, text, date, boolean) TO openexclusa_dienst;

-- Leitungen einer Ebene (für die Mail): Name und Adresse.
CREATE FUNCTION openexclusa.ad_leitungen_der_ebene(p_tenant uuid, p_dn text, p_beginn date)
    RETURNS TABLE(user_id uuid, name text, email text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT u.id, u.display_name, u.email FROM openexclusa.ad_leitungen l
      JOIN openexclusa.users u ON u.id = l.user_id AND NOT u.disabled
     WHERE l.tenant_id = p_tenant AND openexclusa.dn_norm(l.dn) = openexclusa.dn_norm(p_dn)
       AND l.gueltig_ab <= greatest(openexclusa.heute(), coalesce(p_beginn, openexclusa.heute()))
       AND (l.gueltig_bis IS NULL OR l.gueltig_bis >= openexclusa.heute())
       AND openexclusa.person_in_tenant(l.user_id, p_tenant)
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_leitungen_der_ebene(uuid, text, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_leitungen_der_ebene(uuid, text, date) TO openexclusa_dienst;

-- ---------------------------------------------------------------------------
-- Positionen und Verlauf

CREATE TABLE openexclusa.ad_antrag_positionen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    antrag_id uuid NOT NULL REFERENCES openexclusa.ad_antraege (id) ON DELETE CASCADE,
    herkunft text NOT NULL,
    eintrag_id uuid,
    name text DEFAULT '' NOT NULL,
    art text DEFAULT '' NOT NULL,
    gruppe_guid bytea,
    gruppe_dn text DEFAULT '' NOT NULL,
    text text DEFAULT '' NOT NULL,
    begruendung text DEFAULT '' NOT NULL,
    entscheidung text DEFAULT 'offen' NOT NULL,
    notiz text DEFAULT '' NOT NULL,
    zustimmung text DEFAULT '' NOT NULL,
    reihe integer DEFAULT 0 NOT NULL,
    CONSTRAINT ad_antrag_positionen_herkunft_check CHECK (herkunft IN ('katalog', 'postfach', 'sonderwunsch')),
    CONSTRAINT ad_antrag_positionen_entscheidung_check CHECK (entscheidung IN ('offen', 'angenommen', 'gestrichen')),
    CONSTRAINT ad_antrag_positionen_text_check CHECK (char_length(name) <= 100 AND char_length(art) <= 20
        AND char_length(text) <= 300 AND char_length(begruendung) <= 500 AND char_length(notiz) <= 500
        AND char_length(zustimmung) <= 300 AND char_length(gruppe_dn) <= 1000
        AND (gruppe_guid IS NULL OR octet_length(gruppe_guid) = 16))
);
CREATE INDEX ad_antrag_positionen_antrag ON openexclusa.ad_antrag_positionen (antrag_id, reihe);
ALTER TABLE openexclusa.ad_antrag_positionen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_antrag_positionen_select ON openexclusa.ad_antrag_positionen FOR SELECT TO openexclusa_app
    USING (antrag_id IN (SELECT a.id FROM openexclusa.ad_antraege a));
GRANT SELECT ON openexclusa.ad_antrag_positionen TO openexclusa_app;

CREATE TABLE openexclusa.ad_antrag_verlauf (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    antrag_id uuid REFERENCES openexclusa.ad_antraege (id) ON DELETE CASCADE,
    mitteilung_id uuid REFERENCES openexclusa.ad_mitteilungen (id) ON DELETE CASCADE,
    art text NOT NULL,
    text text DEFAULT '' NOT NULL,
    sichtbar text DEFAULT 'alle' NOT NULL,
    von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    am timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_antrag_verlauf_ziel_check CHECK (antrag_id IS NOT NULL OR mitteilung_id IS NOT NULL),
    CONSTRAINT ad_antrag_verlauf_check CHECK (art ~ '^[a-z_]{1,30}$' AND char_length(text) <= 2000 AND sichtbar IN ('alle', 'it'))
);
CREATE INDEX ad_antrag_verlauf_antrag ON openexclusa.ad_antrag_verlauf (antrag_id, id);
CREATE INDEX ad_antrag_verlauf_mitteilung ON openexclusa.ad_antrag_verlauf (mitteilung_id, id);
ALTER TABLE openexclusa.ad_antrag_verlauf ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_antrag_verlauf_select ON openexclusa.ad_antrag_verlauf FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR (sichtbar = 'alle' AND antrag_id IN (SELECT a.id FROM openexclusa.ad_antraege a)));
GRANT SELECT ON openexclusa.ad_antrag_verlauf TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_verlauf_schreiben(p_tenant uuid, p_antrag uuid, p_mitteilung uuid, p_art text, p_text text, p_sichtbar text)
    RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    INSERT INTO openexclusa.ad_antrag_verlauf (tenant_id, antrag_id, mitteilung_id, art, text, sichtbar, von)
    VALUES (p_tenant, p_antrag, p_mitteilung, p_art, left(coalesce(p_text, ''), 2000), p_sichtbar, openexclusa.current_user_id())
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_verlauf_schreiben(uuid, uuid, uuid, text, text, text) FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Mail

ALTER TABLE openexclusa.mail_templates DROP CONSTRAINT mail_templates_kind_check;
ALTER TABLE openexclusa.mail_templates ADD CONSTRAINT mail_templates_kind_check CHECK (kind IN ('antrag.neu', 'antrag.erledigt',
    'antrag.abgelehnt', 'konto.zugang', 'mitteilung.leitung', 'mitteilung.erinnerung', 'mitteilung.eskalation', 'mitteilung.klaeren',
    'antrag.rueckfrage', 'antrag.angenommen'));
ALTER TABLE openexclusa.mail_outbox DROP CONSTRAINT mail_outbox_kind_check;
ALTER TABLE openexclusa.mail_outbox ADD CONSTRAINT mail_outbox_kind_check CHECK (kind IN ('test', 'antrag.neu', 'antrag.erledigt',
    'antrag.abgelehnt', 'konto.zugang', 'auftrag', 'mitteilung.leitung', 'mitteilung.erinnerung', 'mitteilung.eskalation',
    'mitteilung.klaeren', 'antrag.rueckfrage', 'antrag.angenommen'));
ALTER TABLE openexclusa.tenant_mail ADD COLUMN on_mitteilung boolean DEFAULT true NOT NULL;
GRANT INSERT (on_mitteilung), UPDATE (on_mitteilung) ON openexclusa.tenant_mail TO openexclusa_app;

-- ---------------------------------------------------------------------------
-- Ablauf: Mitteilung

-- Rolle der angemeldeten Person für Mitteilungen: it (admin/verwalter),
-- personal oder NULL.
CREATE FUNCTION openexclusa.ad_mitteilung_rolle(p_tenant uuid) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT CASE
        WHEN p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])) THEN 'it'
        WHEN p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['personal'])) THEN 'personal'
    END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_rolle(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_rolle(uuid) TO openexclusa_app;

CREATE FUNCTION openexclusa.name_schluessel(p text) RETURNS text
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT translate(lower(regexp_replace(coalesce(p, ''), '[[:space:]]', '', 'g')),
        'äöüßáàâãåéèêëíìîïóòôõúùûçñ', 'aousaaaaaeeeeiiiiooooouuucn')
$$;

-- Frist der Leitung: Zuordnung + frist_tage, höchstens bis Beginn − Vorlauf,
-- frühestens morgen.
CREATE FUNCTION openexclusa.ad_frist(p_tenant uuid, p_beginn text) RETURNS date
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    e openexclusa.ad_mitteilung_einstellungen := openexclusa.ad_mitteilung_einstellung(p_tenant);
    f date := openexclusa.heute() + e.frist_tage;
BEGIN
    IF p_beginn ~ '^\d{4}-\d{2}-\d{2}$' THEN
        f := least(f, p_beginn::date - e.vorlauf_tage);
    END IF;
    RETURN greatest(f, openexclusa.heute() + 1);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_frist(uuid, text) FROM PUBLIC;

-- Mitteilung prüfen und, wenn möglich, einer Leitung zuordnen. Ergebnis:
-- Zustand der Mitteilung und ID des neuen Antrags (oder NULL).
CREATE FUNCTION openexclusa.ad_mitteilung_verarbeiten(p_id uuid, p_dublette_pruefen boolean, p_pruefung boolean)
    RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    m openexclusa.ad_mitteilungen;
    dub uuid;
    ebene record;
    neu uuid;
    beginn date;
BEGIN
    SELECT * INTO m FROM openexclusa.ad_mitteilungen WHERE id = p_id FOR UPDATE;
    beginn := CASE WHEN m.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' THEN (m.daten->>'beginn')::date END;
    IF p_dublette_pruefen THEN
        SELECT x.id INTO dub FROM openexclusa.ad_mitteilungen x
         WHERE x.tenant_id = m.tenant_id AND x.id <> m.id AND x.status IN ('zu_klaeren', 'zugeordnet') AND x.anonymisiert_am IS NULL
           AND ((coalesce(m.daten->>'personalnummer', '') <> '' AND x.daten->>'personalnummer' = m.daten->>'personalnummer')
                OR (openexclusa.name_schluessel(x.daten->>'vorname') || '|' || openexclusa.name_schluessel(x.daten->>'nachname')
                      = openexclusa.name_schluessel(m.daten->>'vorname') || '|' || openexclusa.name_schluessel(m.daten->>'nachname')
                    AND x.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' AND beginn IS NOT NULL
                    AND abs((x.daten->>'beginn')::date - beginn) <= 31))
         ORDER BY x.erstellt_am LIMIT 1;
        IF dub IS NULL THEN
            SELECT a.mitteilung_id INTO dub FROM openexclusa.ad_antraege a
             WHERE a.tenant_id = m.tenant_id AND a.art = 'eintritt' AND a.status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen')
               AND a.mitteilung_id IS DISTINCT FROM m.id
               AND openexclusa.name_schluessel(a.daten->>'vorname') || '|' || openexclusa.name_schluessel(a.daten->>'nachname')
                     = openexclusa.name_schluessel(m.daten->>'vorname') || '|' || openexclusa.name_schluessel(m.daten->>'nachname')
               AND a.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' AND beginn IS NOT NULL
               AND abs((a.daten->>'beginn')::date - beginn) <= 31
             LIMIT 1;
            IF FOUND AND dub IS NULL THEN
                dub := m.id; -- Antrag ohne Mitteilung: Verweis auf sich selbst heißt „offener Antrag“
            END IF;
        END IF;
        IF dub IS NOT NULL THEN
            UPDATE openexclusa.ad_mitteilungen SET status = 'zu_klaeren', klaerung = 'dublette',
                   dublette_von = nullif(dub, m.id), klaerung_text = CASE WHEN dub = m.id THEN 'offener Antrag ohne Mitteilung' ELSE '' END
             WHERE id = m.id;
            RETURN NULL;
        END IF;
    END IF;
    IF p_pruefung THEN
        UPDATE openexclusa.ad_mitteilungen SET status = 'zu_klaeren', klaerung = 'pruefung', klaerung_text = '' WHERE id = m.id;
        RETURN NULL;
    END IF;
    IF m.ou_dn = '' OR m.ou_guid IS NULL THEN
        UPDATE openexclusa.ad_mitteilungen SET status = 'zu_klaeren', klaerung = 'einheit_unbekannt', klaerung_text = '' WHERE id = m.id;
        RETURN NULL;
    END IF;
    SELECT * INTO ebene FROM openexclusa.ad_leitung_ebene(m.tenant_id, m.ou_dn, beginn);
    IF NOT FOUND THEN
        UPDATE openexclusa.ad_mitteilungen SET status = 'zu_klaeren', klaerung = 'keine_leitung', klaerung_text = '' WHERE id = m.id;
        RETURN NULL;
    END IF;
    INSERT INTO openexclusa.ad_antraege (tenant_id, art, status, daten, erstellt_von, mitteilung_id, directory_id, ou_guid, ou_dn,
            zustaendig_ou_guid, zustaendig_ou_dn, faellig_am)
    VALUES (m.tenant_id, 'eintritt', 'bei_leitung',
            jsonb_strip_nulls(jsonb_build_object('vorname', m.daten->>'vorname', 'nachname', m.daten->>'nachname',
                'beginn', m.daten->>'beginn', 'befristet_bis', nullif(m.daten->>'befristet_bis', ''), 'titel', nullif(m.daten->>'titel', ''),
                'ou_id', openexclusa.guid_text(m.ou_guid), 'ou', m.ou_dn)),
            coalesce(openexclusa.current_user_id(), m.erstellt_von), m.id, m.directory_id, m.ou_guid, m.ou_dn,
            ebene.ou_guid, ebene.dn, openexclusa.ad_frist(m.tenant_id, m.daten->>'beginn'))
    RETURNING id INTO neu;
    UPDATE openexclusa.ad_mitteilungen SET status = 'zugeordnet', klaerung = '', klaerung_text = '', dublette_von = NULL WHERE id = m.id;
    PERFORM openexclusa.ad_verlauf_schreiben(m.tenant_id, neu, m.id, 'zugeordnet', ebene.dn, 'alle');
    RETURN neu;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_verarbeiten(uuid, boolean, boolean) FROM PUBLIC;

CREATE FUNCTION openexclusa.ad_mitteilung_anlegen(p_tenant uuid, p_quelle text, p_vermerk text, p_daten jsonb,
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
    IF p_quelle <> 'maske' THEN
        RAISE EXCEPTION 'ungültige Quelle' USING ERRCODE = '22023';
    END IF;
    IF p_directory IS NOT NULL AND NOT EXISTS (SELECT 1 FROM openexclusa.directories d WHERE d.id = p_directory AND d.tenant_id = p_tenant) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    INSERT INTO openexclusa.ad_mitteilungen AS t (tenant_id, quelle, quelle_vermerk, daten, directory_id, ou_guid, ou_dn, erstellt_von)
    VALUES (p_tenant, p_quelle, CASE WHEN r = 'it' THEN coalesce(p_vermerk, '') ELSE '' END, p_daten, p_directory, p_ou_guid,
            coalesce(p_ou_dn, ''), openexclusa.current_user_id())
    RETURNING t.* INTO neu;
    a := openexclusa.ad_mitteilung_verarbeiten(neu.id, true,
        r = 'personal' AND (openexclusa.ad_mitteilung_einstellung(p_tenant)).pruefung_durch_it);
    RETURN QUERY SELECT m.id, m.nummer, m.status, a FROM openexclusa.ad_mitteilungen m WHERE m.id = neu.id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_anlegen(uuid, text, text, jsonb, uuid, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_anlegen(uuid, text, text, jsonb, uuid, bytea, text) TO openexclusa_app;

-- Zuordnen durch die IT (aus „zu klären“): Einheit setzen (optional), ohne
-- erneute Dubletten- und Freigabeprüfung.
CREATE FUNCTION openexclusa.ad_mitteilung_zuordnen(p_id uuid, p_directory uuid, p_ou_guid bytea, p_ou_dn text)
    RETURNS TABLE(status text, antrag_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    t uuid;
    a uuid;
BEGIN
    SELECT m.tenant_id INTO t FROM openexclusa.ad_mitteilungen m WHERE m.id = p_id AND m.status = 'zu_klaeren' FOR UPDATE;
    IF t IS NULL OR openexclusa.ad_mitteilung_rolle(t) IS DISTINCT FROM 'it' THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF p_ou_dn IS NOT NULL AND p_ou_dn <> '' THEN
        IF p_directory IS NULL OR NOT EXISTS (SELECT 1 FROM openexclusa.directories d WHERE d.id = p_directory AND d.tenant_id = t) THEN
            RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
        END IF;
        UPDATE openexclusa.ad_mitteilungen SET directory_id = p_directory, ou_guid = p_ou_guid, ou_dn = p_ou_dn WHERE id = p_id;
    END IF;
    UPDATE openexclusa.ad_mitteilungen SET bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now() WHERE id = p_id;
    a := openexclusa.ad_mitteilung_verarbeiten(p_id, false, false);
    RETURN QUERY SELECT m.status, a FROM openexclusa.ad_mitteilungen m WHERE m.id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_zuordnen(uuid, uuid, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_zuordnen(uuid, uuid, bytea, text) TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_mitteilung_verwerfen(p_id uuid, p_grund text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    t uuid;
BEGIN
    SELECT m.tenant_id INTO t FROM openexclusa.ad_mitteilungen m WHERE m.id = p_id AND m.status = 'zu_klaeren' FOR UPDATE;
    IF t IS NULL OR openexclusa.ad_mitteilung_rolle(t) IS DISTINCT FROM 'it' THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF char_length(btrim(coalesce(p_grund, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_mitteilungen SET status = 'verworfen', klaerung_text = left(btrim(p_grund), 1000),
           bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now(), abgeschlossen_am = now()
     WHERE id = p_id;
    PERFORM openexclusa.ad_verlauf_schreiben(t, NULL, p_id, 'verworfen', p_grund, 'it');
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_verwerfen(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_verwerfen(uuid, text) TO openexclusa_app;

-- Stornieren (Einstellung kommt nicht zustande): HR oder IT, bis das
-- Konto angelegt ist. Ein laufender Antrag wird zurückgezogen. Ergebnis: ID
-- des zurückgezogenen Antrags (für Bescheide) oder NULL.
CREATE FUNCTION openexclusa.ad_mitteilung_stornieren(p_id uuid, p_grund text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    t uuid;
    a uuid;
BEGIN
    SELECT m.tenant_id INTO t FROM openexclusa.ad_mitteilungen m WHERE m.id = p_id AND m.status IN ('zu_klaeren', 'zugeordnet') FOR UPDATE;
    IF t IS NULL OR openexclusa.ad_mitteilung_rolle(t) IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF char_length(btrim(coalesce(p_grund, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    IF EXISTS (SELECT 1 FROM openexclusa.ad_antraege x WHERE x.mitteilung_id = p_id AND x.status = 'erledigt') THEN
        RAISE EXCEPTION 'Das Konto ist schon angelegt; jetzt ist es ein Austritt.' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_antraege SET status = 'zurueckgezogen', antwort = left(btrim(p_grund), 1000),
           bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
     WHERE mitteilung_id = p_id AND status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen')
    RETURNING id INTO a;
    UPDATE openexclusa.ad_mitteilungen SET status = 'storniert', klaerung_text = left(btrim(p_grund), 1000),
           bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now(), abgeschlossen_am = now()
     WHERE id = p_id;
    PERFORM openexclusa.ad_verlauf_schreiben(t, a, p_id, 'storniert', p_grund, 'alle');
    RETURN a;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_stornieren(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_stornieren(uuid, text) TO openexclusa_app;

-- Berichtigen: HR, solange die Leitung nicht eingereicht hat; IT
-- immer bis zum Konto, mit Grund. Feste Felder im laufenden Antrag ziehen mit.
CREATE FUNCTION openexclusa.ad_mitteilung_berichtigen(p_id uuid, p_daten jsonb, p_grund text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    m openexclusa.ad_mitteilungen;
    r text;
    a openexclusa.ad_antraege;
BEGIN
    SELECT * INTO m FROM openexclusa.ad_mitteilungen WHERE id = p_id AND status IN ('zu_klaeren', 'zugeordnet') FOR UPDATE;
    r := CASE WHEN m.id IS NULL THEN NULL ELSE openexclusa.ad_mitteilung_rolle(m.tenant_id) END;
    IF r IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    SELECT * INTO a FROM openexclusa.ad_antraege WHERE mitteilung_id = p_id AND status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen')
       FOR UPDATE;
    IF r = 'personal' AND a.id IS NOT NULL AND (a.status <> 'bei_leitung' OR a.eingereicht_am IS NOT NULL) THEN
        RAISE EXCEPTION 'Die Leitung hat schon eingereicht; Änderungen nur noch über die IT.' USING ERRCODE = '42501';
    END IF;
    IF r = 'it' AND char_length(btrim(coalesce(p_grund, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_mitteilungen SET daten = p_daten, bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
     WHERE id = p_id;
    IF a.id IS NOT NULL THEN
        UPDATE openexclusa.ad_antraege SET daten = (daten - 'vorname' - 'nachname' - 'beginn' - 'befristet_bis' - 'titel')
               || jsonb_strip_nulls(jsonb_build_object('vorname', p_daten->>'vorname', 'nachname', p_daten->>'nachname',
                    'beginn', p_daten->>'beginn', 'befristet_bis', nullif(p_daten->>'befristet_bis', ''), 'titel', nullif(p_daten->>'titel', '')))
         WHERE id = a.id;
    END IF;
    PERFORM openexclusa.ad_verlauf_schreiben(m.tenant_id, a.id, p_id, 'berichtigt', coalesce(p_grund, ''), 'alle');
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_berichtigen(uuid, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_berichtigen(uuid, jsonb, text) TO openexclusa_app;

-- Liste für HR: je Mitteilung nur Zustand und Zeitpunkte des Antrags.
CREATE FUNCTION openexclusa.ad_mitteilung_vorgaenge(p_tenant uuid)
    RETURNS TABLE(mitteilung_id uuid, nummer bigint, status text, eingereicht_am timestamp with time zone,
                  angenommen_am timestamp with time zone, bearbeitet_am timestamp with time zone, zustaendig text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT ON (a.mitteilung_id) a.mitteilung_id, a.nummer, a.status, a.eingereicht_am, a.angenommen_am, a.bearbeitet_am,
           a.zustaendig_ou_dn
      FROM openexclusa.ad_antraege a
     WHERE a.tenant_id = p_tenant AND a.mitteilung_id IS NOT NULL AND openexclusa.ad_mitteilung_rolle(p_tenant) IS NOT NULL
     ORDER BY a.mitteilung_id, a.erstellt_am DESC
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_vorgaenge(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_vorgaenge(uuid) TO openexclusa_app;

-- ---------------------------------------------------------------------------
-- Ablauf: Antrag

CREATE FUNCTION openexclusa.ad_antrag_sperren(p_id uuid) RETURNS openexclusa.ad_antraege
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege;
BEGIN
    SELECT * INTO a FROM openexclusa.ad_antraege WHERE id = p_id FOR UPDATE;
    IF a.id IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    RETURN a;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_sperren(uuid) FROM PUBLIC;

CREATE FUNCTION openexclusa.ad_ist_it(p_tenant uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$ SELECT coalesce(openexclusa.ad_rolle(p_tenant), '') IN ('admin', 'verwalter') $$;
REVOKE ALL ON FUNCTION openexclusa.ad_ist_it(uuid) FROM PUBLIC;

CREATE FUNCTION openexclusa.ad_antrag_handelnd(a openexclusa.ad_antraege) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.mitteilung_id IS NOT NULL
       AND openexclusa.ad_darf_handeln(a.tenant_id, a.ou_dn, a.zustaendig_ou_dn, a.zustaendig_user, a.daten->>'beginn')
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_handelnd(openexclusa.ad_antraege) FROM PUBLIC;

-- Einreichen: wer handeln darf (oder die IT im Auftrag). Positionen kommen als
-- [{"eintrag": uuid}], Sonderwünsche als [{"text", "begruendung"}]; jede
-- Position muss im Angebot der handelnden Person liegen (ad_angebot, 0017).
-- p_daten: nur die Felder, die die Leitung ergänzen darf.
CREATE FUNCTION openexclusa.ad_antrag_einreichen(p_id uuid, p_daten jsonb, p_positionen jsonb, p_sonder jsonb, p_text text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
    it boolean := openexclusa.ad_ist_it(a.tenant_id);
    p jsonb;
    e record;
    n int := 0;
BEGIN
    IF a.mitteilung_id IS NULL OR NOT (openexclusa.ad_antrag_handelnd(a) OR it) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.status NOT IN ('bei_leitung', 'rueckfrage') THEN
        RAISE EXCEPTION 'Der Antrag ist schon eingereicht.' USING ERRCODE = '22023';
    END IF;
    IF a.status = 'rueckfrage' AND char_length(btrim(coalesce(p_text, ''))) < 3 THEN
        RAISE EXCEPTION 'Bitte die Rückfrage beantworten.' USING ERRCODE = '22023';
    END IF;
    IF jsonb_typeof(p_positionen) <> 'array' OR jsonb_array_length(p_positionen) > 60
       OR jsonb_typeof(p_sonder) <> 'array' OR jsonb_array_length(p_sonder) > 10 THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    DELETE FROM openexclusa.ad_antrag_positionen WHERE antrag_id = p_id;
    FOR p IN SELECT * FROM jsonb_array_elements(p_positionen) LOOP
        SELECT * INTO e FROM openexclusa.ad_angebot(p_id) g WHERE g.id::text = p->>'eintrag';
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Diese Berechtigung gehört nicht zu Ihrer Einheit.' USING ERRCODE = '42501';
        END IF;
        n := n + 1;
        INSERT INTO openexclusa.ad_antrag_positionen (antrag_id, herkunft, eintrag_id, name, art, gruppe_guid, gruppe_dn, reihe)
        VALUES (p_id, e.herkunft, e.id, e.name, e.art, e.gruppe_guid, e.gruppe_dn, n)
        ON CONFLICT DO NOTHING;
    END LOOP;
    IF (SELECT count(DISTINCT eintrag_id) FROM openexclusa.ad_antrag_positionen WHERE antrag_id = p_id) <> n THEN
        RAISE EXCEPTION 'Eine Berechtigung ist doppelt gewählt.' USING ERRCODE = '22023';
    END IF;
    FOR p IN SELECT * FROM jsonb_array_elements(p_sonder) LOOP
        IF char_length(btrim(coalesce(p->>'text', ''))) < 3 OR char_length(btrim(coalesce(p->>'begruendung', ''))) < 10
           OR char_length(p->>'text') > 300 OR char_length(p->>'begruendung') > 500 THEN
            RAISE EXCEPTION 'Sonderwunsch braucht „Was“ und eine Begründung (mindestens 10 Zeichen).' USING ERRCODE = '22023';
        END IF;
        n := n + 1;
        INSERT INTO openexclusa.ad_antrag_positionen (antrag_id, herkunft, text, begruendung, reihe)
        VALUES (p_id, 'sonderwunsch', btrim(p->>'text'), btrim(p->>'begruendung'), n);
    END LOOP;
    UPDATE openexclusa.ad_antraege SET status = 'offen',
           daten = (daten - 'telefon' - 'bemerkung' - 'wie_konto') || coalesce(p_daten, '{}'::jsonb),
           eingereicht_von = openexclusa.current_user_id(), eingereicht_am = now()
     WHERE id = p_id;
    PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id,
        CASE WHEN a.status = 'rueckfrage' THEN 'antwort' ELSE 'eingereicht' END, coalesce(p_text, ''), 'alle');
END
$$;

-- Abgeben: nach oben (nächsthöhere Ebene mit Leitung) oder zurück an die IT.
-- Ergebnis: neue zuständige Ebene (bei „hoeher“) oder ''.
CREATE FUNCTION openexclusa.ad_antrag_abgeben(p_id uuid, p_wohin text, p_grund text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
    ebene record;
BEGIN
    IF NOT openexclusa.ad_antrag_handelnd(a) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF char_length(btrim(coalesce(p_grund, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    IF p_wohin = 'hoeher' THEN
        IF a.status <> 'bei_leitung' THEN
            RAISE EXCEPTION 'Der Antrag ist schon eingereicht.' USING ERRCODE = '22023';
        END IF;
        SELECT * INTO ebene FROM openexclusa.ad_leitung_ebene(a.tenant_id, a.zustaendig_ou_dn, (a.daten->>'beginn')::date, true);
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Über dieser Einheit ist keine Leitung eingetragen. Bitte an die IT zurückgeben.' USING ERRCODE = '22023';
        END IF;
        UPDATE openexclusa.ad_antraege SET zustaendig_ou_dn = ebene.dn, zustaendig_ou_guid = ebene.ou_guid, zustaendig_user = NULL,
               stufe = stufe + 1, erinnerungen = 0, erinnert_am = NULL, faellig_am = openexclusa.ad_frist(tenant_id, daten->>'beginn')
         WHERE id = p_id;
        PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'abgegeben', p_grund, 'alle');
        PERFORM openexclusa.audit_write(a.tenant_id, 'antrag.weitergeleitet',
            jsonb_build_object('antrag', a.id, 'nummer', a.nummer, 'an', ebene.dn, 'durch', 'leitung'));
        RETURN ebene.dn;
    ELSIF p_wohin = 'it' THEN
        IF a.status NOT IN ('bei_leitung', 'rueckfrage') THEN
            RAISE EXCEPTION 'Der Antrag ist schon eingereicht.' USING ERRCODE = '22023';
        END IF;
        UPDATE openexclusa.ad_antraege SET status = 'zurueckgezogen', antwort = left(btrim(p_grund), 1000),
               bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
         WHERE id = p_id;
        UPDATE openexclusa.ad_mitteilungen SET status = 'zu_klaeren', klaerung = 'zurueck_von_leitung',
               klaerung_text = left(btrim(p_grund), 1000)
         WHERE id = a.mitteilung_id;
        PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'zurueck', p_grund, 'alle');
        RETURN '';
    END IF;
    RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
END
$$;

-- Weiterleiten durch die IT: an eine andere Einheit (neue Zuordnung) oder an
-- eine Person mit Rolle im Mandanten.
CREATE FUNCTION openexclusa.ad_antrag_weiterleiten(p_id uuid, p_directory uuid, p_ou_guid bytea, p_ou_dn text, p_person uuid, p_grund text)
    RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
    ebene record;
BEGIN
    IF NOT openexclusa.ad_ist_it(a.tenant_id) OR a.mitteilung_id IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.status <> 'bei_leitung' THEN
        RAISE EXCEPTION 'Nur Anträge bei der Leitung lassen sich weiterleiten.' USING ERRCODE = '22023';
    END IF;
    IF char_length(btrim(coalesce(p_grund, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    IF p_person IS NOT NULL THEN
        IF NOT openexclusa.person_in_tenant(p_person, a.tenant_id) THEN
            RAISE EXCEPTION 'Die Person hat keine Rolle in diesem Mandanten.' USING ERRCODE = '22023';
        END IF;
        UPDATE openexclusa.ad_antraege SET zustaendig_user = p_person, erinnerungen = 0, erinnert_am = NULL,
               faellig_am = openexclusa.ad_frist(tenant_id, daten->>'beginn')
         WHERE id = p_id;
        PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'weitergeleitet', p_grund, 'alle');
        PERFORM openexclusa.audit_write(a.tenant_id, 'antrag.weitergeleitet',
            jsonb_build_object('antrag', a.id, 'nummer', a.nummer, 'person', p_person, 'durch', 'it'));
        RETURN '';
    END IF;
    IF p_directory IS NULL OR NOT EXISTS (SELECT 1 FROM openexclusa.directories d WHERE d.id = p_directory AND d.tenant_id = a.tenant_id) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    SELECT * INTO ebene FROM openexclusa.ad_leitung_ebene(a.tenant_id, p_ou_dn, (a.daten->>'beginn')::date);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Für diese Einheit und darüber ist keine Leitung eingetragen.' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_antraege SET directory_id = p_directory, ou_guid = p_ou_guid, ou_dn = p_ou_dn,
           daten = daten || jsonb_strip_nulls(jsonb_build_object('ou', p_ou_dn, 'ou_id', openexclusa.guid_text(p_ou_guid))),
           zustaendig_ou_dn = ebene.dn, zustaendig_ou_guid = ebene.ou_guid, zustaendig_user = NULL, erinnerungen = 0, erinnert_am = NULL,
           faellig_am = openexclusa.ad_frist(tenant_id, daten->>'beginn')
     WHERE id = p_id;
    UPDATE openexclusa.ad_mitteilungen SET directory_id = p_directory, ou_guid = p_ou_guid, ou_dn = p_ou_dn WHERE id = a.mitteilung_id;
    PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'weitergeleitet', p_grund, 'alle');
    PERFORM openexclusa.audit_write(a.tenant_id, 'antrag.weitergeleitet',
        jsonb_build_object('antrag', a.id, 'nummer', a.nummer, 'an', ebene.dn, 'durch', 'it'));
    RETURN ebene.dn;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_weiterleiten(uuid, uuid, bytea, text, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_weiterleiten(uuid, uuid, bytea, text, uuid, text) TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_antrag_rueckfrage(p_id uuid, p_text text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
BEGIN
    IF NOT openexclusa.ad_ist_it(a.tenant_id) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.status <> 'offen' THEN
        RAISE EXCEPTION 'Rückfragen gehen nur zu eingereichten Anträgen.' USING ERRCODE = '22023';
    END IF;
    IF char_length(btrim(coalesce(p_text, ''))) < 3 THEN
        RAISE EXCEPTION 'Bitte die Rückfrage formulieren.' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_antraege SET status = 'rueckfrage', antwort = left(btrim(p_text), 1000) WHERE id = p_id;
    PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'rueckfrage', p_text, 'alle');
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_rueckfrage(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_rueckfrage(uuid, text) TO openexclusa_app;

-- Antwort auf eine Rückfrage bei Anträgen ohne Mitteilung (Austritt, Änderung,
-- freier Eintritt): die stellende Person.
CREATE FUNCTION openexclusa.ad_antrag_antworten(p_id uuid, p_text text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
BEGIN
    IF a.mitteilung_id IS NOT NULL OR a.erstellt_von IS DISTINCT FROM openexclusa.current_user_id() OR a.status <> 'rueckfrage' THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF char_length(btrim(coalesce(p_text, ''))) < 3 THEN
        RAISE EXCEPTION 'Bitte die Rückfrage beantworten.' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_antraege SET status = 'offen' WHERE id = p_id;
    PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, NULL, 'antwort', p_text, 'alle');
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_antworten(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_antworten(uuid, text) TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_antrag_notiz(p_id uuid, p_text text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
BEGIN
    IF NOT openexclusa.ad_ist_it(a.tenant_id) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF char_length(btrim(coalesce(p_text, ''))) < 1 OR char_length(p_text) > 2000 THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'notiz', p_text, 'it');
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_notiz(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_notiz(uuid, text) TO openexclusa_app;

-- Annehmen: IT, nur aus „offen“. p_entscheidungen: [{"id", "entscheidung",
-- "notiz", "zustimmung", "gruppe_guid" (hex), "gruppe_dn"}], jede Position genau
-- einmal. Gruppen hat der Server vorher gegen das Verzeichnis geprüft.
CREATE FUNCTION openexclusa.ad_antrag_annehmen(p_id uuid, p_entscheidungen jsonb, p_antwort text) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
    p record;
    e jsonb;
    gestrichen int := 0;
BEGIN
    IF NOT openexclusa.ad_ist_it(a.tenant_id) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.status <> 'offen' OR a.art <> 'eintritt' THEN
        RAISE EXCEPTION 'Nur eingereichte Eintritte lassen sich annehmen.' USING ERRCODE = '22023';
    END IF;
    IF jsonb_typeof(p_entscheidungen) <> 'array' THEN
        RAISE EXCEPTION 'Ungültige Eingabe.' USING ERRCODE = '22023';
    END IF;
    IF (SELECT count(*) FROM openexclusa.ad_antrag_positionen WHERE antrag_id = p_id)
       <> (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_entscheidungen) x)
       OR jsonb_array_length(p_entscheidungen) <> (SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_entscheidungen) x) THEN
        RAISE EXCEPTION 'Bitte über jede Position entscheiden.' USING ERRCODE = '22023';
    END IF;
    FOR p IN SELECT * FROM openexclusa.ad_antrag_positionen WHERE antrag_id = p_id FOR UPDATE LOOP
        SELECT x INTO e FROM jsonb_array_elements(p_entscheidungen) x WHERE x->>'id' = p.id::text;
        IF e IS NULL OR e->>'entscheidung' NOT IN ('angenommen', 'gestrichen') THEN
            RAISE EXCEPTION 'Bitte über jede Position entscheiden.' USING ERRCODE = '22023';
        END IF;
        IF e->>'entscheidung' = 'gestrichen' AND char_length(btrim(coalesce(e->>'notiz', ''))) < 3 THEN
            RAISE EXCEPTION 'Gestrichene Positionen brauchen eine Notiz.' USING ERRCODE = '22023';
        END IF;
        IF e->>'entscheidung' = 'angenommen' AND p.herkunft = 'sonderwunsch' AND char_length(btrim(coalesce(e->>'zustimmung', ''))) < 3 THEN
            RAISE EXCEPTION 'Sonderwünsche brauchen den Vermerk der Zustimmung.' USING ERRCODE = '22023';
        END IF;
        IF e->>'entscheidung' = 'gestrichen' THEN
            gestrichen := gestrichen + 1;
        END IF;
        UPDATE openexclusa.ad_antrag_positionen SET entscheidung = e->>'entscheidung', notiz = left(btrim(coalesce(e->>'notiz', '')), 500),
               zustimmung = left(btrim(coalesce(e->>'zustimmung', '')), 300),
               gruppe_guid = CASE WHEN p.herkunft = 'sonderwunsch' AND e->>'gruppe_guid' ~ '^[0-9a-f]{32}$'
                                  THEN decode(e->>'gruppe_guid', 'hex') ELSE gruppe_guid END,
               gruppe_dn = CASE WHEN p.herkunft = 'sonderwunsch' AND e->>'gruppe_guid' ~ '^[0-9a-f]{32}$'
                                THEN left(coalesce(e->>'gruppe_dn', ''), 1000) ELSE gruppe_dn END
         WHERE id = p.id;
    END LOOP;
    UPDATE openexclusa.ad_antraege SET status = 'angenommen', antwort = left(btrim(coalesce(p_antwort, '')), 1000),
           angenommen_von = openexclusa.current_user_id(), angenommen_am = now()
     WHERE id = p_id;
    PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, 'angenommen', coalesce(p_antwort, ''), 'alle');
    RETURN gestrichen;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_annehmen(uuid, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_annehmen(uuid, jsonb, text) TO openexclusa_app;

-- Entscheiden (wie 0005, enger): Eintritte werden nur aus „angenommen“
-- erledigt; abgelehnt wird aus „offen“ oder „angenommen“ (mit Begründung);
-- Austritt und Änderung wie bisher aus „offen“.
CREATE OR REPLACE FUNCTION openexclusa.ad_antrag_entscheiden(p_id uuid, p_status text, p_antwort text, p_konto text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege;
BEGIN
    SELECT * INTO a FROM openexclusa.ad_antraege WHERE id = p_id AND status IN ('offen', 'angenommen') FOR UPDATE;
    IF a.id IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF coalesce(openexclusa.ad_rolle(a.tenant_id), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_status NOT IN ('erledigt', 'abgelehnt') THEN
        RAISE EXCEPTION 'ungültiger Status' USING ERRCODE = '22023';
    END IF;
    IF p_status = 'erledigt' AND a.art = 'eintritt' AND a.status <> 'angenommen' THEN
        RAISE EXCEPTION 'Einen Eintritt bitte zuerst annehmen.' USING ERRCODE = '22023';
    END IF;
    IF p_status = 'erledigt' AND a.art <> 'eintritt' AND a.status <> 'offen' THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF p_status = 'abgelehnt' AND a.mitteilung_id IS NOT NULL AND char_length(btrim(coalesce(p_antwort, ''))) < 3 THEN
        RAISE EXCEPTION 'Begründung fehlt' USING ERRCODE = '22023';
    END IF;
    UPDATE openexclusa.ad_antraege
       SET status = p_status, antwort = coalesce(p_antwort, ''), konto_id = coalesce(p_konto, ''),
           bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
     WHERE id = p_id;
    IF a.mitteilung_id IS NOT NULL THEN
        UPDATE openexclusa.ad_mitteilungen SET abgeschlossen_am = now() WHERE id = a.mitteilung_id;
        PERFORM openexclusa.ad_verlauf_schreiben(a.tenant_id, p_id, a.mitteilung_id, p_status, coalesce(p_antwort, ''), 'alle');
    END IF;
END
$$;

-- Erledigen nach dem Anlegen des Kontos (im Namen der ausführenden Person,
-- auch beim Vier-Augen-Lauf): nur aus „angenommen“.
CREATE FUNCTION openexclusa.ad_antrag_erledigen(p_id uuid, p_tenant uuid, p_konto text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege := openexclusa.ad_antrag_sperren(p_id);
BEGIN
    IF a.tenant_id <> p_tenant OR NOT openexclusa.ad_ist_it(a.tenant_id) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    PERFORM openexclusa.ad_antrag_entscheiden(p_id, 'erledigt', 'Konto angelegt', p_konto);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_erledigen(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_erledigen(uuid, uuid, text) TO openexclusa_app;

-- Zurückziehen (wie 0005): nur eigene Anträge ohne Mitteilung, nur offen.
CREATE OR REPLACE FUNCTION openexclusa.ad_antrag_zurueckziehen(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_antraege
       SET status = 'zurueckgezogen', bearbeitet_von = openexclusa.current_user_id(), bearbeitet_am = now()
     WHERE id = p_id AND status = 'offen' AND erstellt_von = openexclusa.current_user_id() AND mitteilung_id IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;

-- Namen der Beteiligten (wie 0005), dazu einreichende und annehmende Person;
-- sichtbar, wer den Antrag sehen darf.
DROP FUNCTION openexclusa.ad_antrag_namen(uuid);
CREATE FUNCTION openexclusa.ad_antrag_namen(p_tenant uuid)
    RETURNS TABLE(id uuid, von text, von_mail text, bearbeiter text, eingereicht text, angenommen text, zustaendig text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.id, coalesce(u.display_name, ''), coalesce(u.email, ''), coalesce(b.display_name, ''),
           coalesce(e.display_name, ''), coalesce(g.display_name, ''), coalesce(z.display_name, '')
      FROM openexclusa.ad_antraege a
      LEFT JOIN openexclusa.users u ON u.id = a.erstellt_von
      LEFT JOIN openexclusa.users b ON b.id = a.bearbeitet_von
      LEFT JOIN openexclusa.users e ON e.id = a.eingereicht_von
      LEFT JOIN openexclusa.users g ON g.id = a.angenommen_von
      LEFT JOIN openexclusa.users z ON z.id = a.zustaendig_user
     WHERE a.tenant_id = p_tenant
       AND (p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
            OR (a.mitteilung_id IS NULL AND a.erstellt_von = openexclusa.current_user_id())
            OR openexclusa.ad_antrag_handelnd(a))
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_namen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_namen(uuid) TO openexclusa_app;

-- Audit der Anträge (wie 0005), ohne Namen, ohne Personalnummer.
CREATE OR REPLACE FUNCTION openexclusa.ad_antraege_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, CASE WHEN NEW.status = 'bei_leitung' THEN 'antrag.bei_leitung' ELSE 'antrag.gestellt' END,
            jsonb_strip_nulls(jsonb_build_object('antrag', NEW.id, 'nummer', NEW.nummer, 'art', NEW.art,
                'mitteilung', NEW.mitteilung_id, 'zustaendig', nullif(NEW.zustaendig_ou_dn, ''))));
    ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'antrag.' || NEW.status,
            jsonb_strip_nulls(jsonb_build_object('antrag', NEW.id, 'nummer', NEW.nummer, 'art', NEW.art, 'konto', nullif(NEW.konto_id, ''),
                'antwort', nullif(NEW.antwort, ''))));
    END IF;
    RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------
-- Fristen (Dienst-Rolle): fällige Anträge bei der Leitung. Erinnern (höchstens
-- zweimal), danach einmal je Ebene nach oben weitergeben. Gesperrt mit SKIP
-- LOCKED, damit mehrere Server nichts doppelt tun. Ergebnis: was zu melden ist.
CREATE FUNCTION openexclusa.ad_antrag_fristen()
    RETURNS TABLE(antrag_id uuid, tenant_id uuid, aktion text, ebene text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege;
    e openexclusa.ad_mitteilung_einstellungen;
    neu record;
BEGIN
    FOR a IN SELECT * FROM openexclusa.ad_antraege x
              WHERE x.status = 'bei_leitung' AND x.faellig_am <= openexclusa.heute()
              ORDER BY x.faellig_am FOR UPDATE SKIP LOCKED LOOP
        e := openexclusa.ad_mitteilung_einstellung(a.tenant_id);
        IF a.erinnert_am IS NOT NULL AND a.erinnert_am > now() - make_interval(days => e.erinnerung_tage) THEN
            CONTINUE;
        END IF;
        IF a.erinnerungen < 2 THEN
            UPDATE openexclusa.ad_antraege SET erinnerungen = erinnerungen + 1, erinnert_am = now() WHERE id = a.id;
            INSERT INTO openexclusa.ad_antrag_verlauf (tenant_id, antrag_id, mitteilung_id, art, text, sichtbar)
            VALUES (a.tenant_id, a.id, a.mitteilung_id, 'erinnert', '', 'alle');
            antrag_id := a.id; tenant_id := a.tenant_id; aktion := 'erinnerung'; ebene := a.zustaendig_ou_dn;
            RETURN NEXT;
            CONTINUE;
        END IF;
        IF NOT e.eskalation THEN
            CONTINUE;
        END IF;
        SELECT * INTO neu FROM openexclusa.ad_leitung_ebene(a.tenant_id, a.zustaendig_ou_dn,
            CASE WHEN a.daten->>'beginn' ~ '^\d{4}-\d{2}-\d{2}$' THEN (a.daten->>'beginn')::date END, true);
        IF NOT FOUND THEN
            -- Keine höhere Ebene: bleibt überfällig, nicht jede Stunde erneut prüfen.
            UPDATE openexclusa.ad_antraege SET erinnert_am = now() WHERE id = a.id;
            CONTINUE;
        END IF;
        UPDATE openexclusa.ad_antraege SET zustaendig_ou_dn = neu.dn, zustaendig_ou_guid = neu.ou_guid, zustaendig_user = NULL,
               stufe = stufe + 1, erinnerungen = 0, erinnert_am = now(),
               faellig_am = openexclusa.heute() + e.erinnerung_tage
         WHERE id = a.id;
        INSERT INTO openexclusa.ad_antrag_verlauf (tenant_id, antrag_id, mitteilung_id, art, text, sichtbar)
        VALUES (a.tenant_id, a.id, a.mitteilung_id, 'eskaliert', neu.dn, 'alle');
        PERFORM openexclusa.audit_write(a.tenant_id, 'antrag.eskaliert',
            jsonb_build_object('antrag', a.id, 'nummer', a.nummer, 'von', a.zustaendig_ou_dn, 'an', neu.dn));
        antrag_id := a.id; tenant_id := a.tenant_id; aktion := 'eskalation'; ebene := neu.dn;
        RETURN NEXT;
    END LOOP;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_fristen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_fristen() TO openexclusa_dienst;

-- Löschfrist (Dienst-Rolle, täglich): Mitteilungen und Anträge verlieren nach
-- Abschluss ihren Inhalt; Nummer, Zustand, Einheit, Konto-ID, Zeitpunkte bleiben.
CREATE FUNCTION openexclusa.ad_mitteilungen_loeschen() RETURNS TABLE(mitteilungen integer, antraege integer)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    n_m int;
    n_a int;
    t record;
BEGIN
    mitteilungen := 0; antraege := 0;
    FOR t IN SELECT x.id FROM openexclusa.tenants x LOOP
        WITH e AS (SELECT * FROM openexclusa.ad_mitteilung_einstellung(t.id)),
        z AS (
            SELECT m.id FROM openexclusa.ad_mitteilungen m, e
             WHERE m.tenant_id = t.id AND m.anonymisiert_am IS NULL AND (
                   (m.status IN ('verworfen', 'storniert') AND coalesce(m.abgeschlossen_am, m.erstellt_am) < now() - make_interval(days => e.frist_verworfen_tage))
                OR (m.status = 'zugeordnet' AND m.abgeschlossen_am IS NOT NULL AND m.abgeschlossen_am < now() - make_interval(days => e.frist_mitteilung_tage))
                OR (m.status = 'zugeordnet' AND m.abgeschlossen_am IS NULL AND EXISTS (
                        SELECT 1 FROM openexclusa.ad_antraege a WHERE a.mitteilung_id = m.id
                           AND a.status IN ('erledigt', 'abgelehnt', 'zurueckgezogen')
                           AND coalesce(a.bearbeitet_am, a.erstellt_am) < now() - make_interval(days => e.frist_mitteilung_tage))
                    AND NOT EXISTS (SELECT 1 FROM openexclusa.ad_antraege a WHERE a.mitteilung_id = m.id
                           AND a.status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen'))))
        ), u AS (
            UPDATE openexclusa.ad_mitteilungen m SET daten = '{}'::jsonb, klaerung_text = '', quelle_vermerk = '', anonymisiert_am = now()
              FROM z WHERE m.id = z.id RETURNING m.id
        ), v AS (
            UPDATE openexclusa.ad_antrag_verlauf l SET text = '' FROM u WHERE l.mitteilung_id = u.id AND l.antrag_id IS NULL RETURNING 1
        )
        SELECT count(*) INTO n_m FROM u;
        WITH e AS (SELECT * FROM openexclusa.ad_mitteilung_einstellung(t.id)),
        z AS (
            SELECT a.id FROM openexclusa.ad_antraege a, e
             WHERE a.tenant_id = t.id AND a.anonymisiert_am IS NULL AND a.status IN ('erledigt', 'abgelehnt', 'zurueckgezogen')
               AND coalesce(a.bearbeitet_am, a.erstellt_am) < now() - make_interval(months => e.frist_antrag_monate)
        ), u AS (
            UPDATE openexclusa.ad_antraege a SET daten = '{}'::jsonb, antwort = '', anonymisiert_am = now() FROM z WHERE a.id = z.id RETURNING a.id
        ), p AS (
            UPDATE openexclusa.ad_antrag_positionen p SET text = '', begruendung = '', notiz = '', zustimmung = '' FROM u WHERE p.antrag_id = u.id RETURNING 1
        ), v AS (
            UPDATE openexclusa.ad_antrag_verlauf l SET text = '' FROM u WHERE l.antrag_id = u.id RETURNING 1
        )
        SELECT count(*) INTO n_a FROM u;
        IF n_m > 0 OR n_a > 0 THEN
            PERFORM openexclusa.audit_write(t.id, 'mitteilung.anonymisiert', jsonb_build_object('mitteilungen', n_m, 'antraege', n_a));
        END IF;
        mitteilungen := mitteilungen + n_m; antraege := antraege + n_a;
    END LOOP;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilungen_loeschen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilungen_loeschen() TO openexclusa_dienst;

-- Protokoll des Eintritts: Mitteilung, Beteiligte, Positionen, Personalnummer.
CREATE FUNCTION openexclusa.ad_protokoll_mitteilung(p_tenant uuid, p_konto text, p_antrag uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_antraege;
    m openexclusa.ad_mitteilungen;
BEGIN
    SELECT * INTO a FROM openexclusa.ad_antraege WHERE id = p_antrag AND tenant_id = p_tenant;
    IF a.id IS NULL THEN
        RETURN;
    END IF;
    SELECT * INTO m FROM openexclusa.ad_mitteilungen WHERE id = a.mitteilung_id;
    UPDATE openexclusa.ad_protokolle SET
           inhalt = inhalt || jsonb_build_object('antrag', coalesce(inhalt->'antrag', '{}'::jsonb) || jsonb_strip_nulls(jsonb_build_object(
               'nummer', a.nummer,
               'mitteilung', m.nummer,
               'quelle', CASE WHEN m.id IS NOT NULL THEN m.quelle || CASE WHEN m.quelle_vermerk <> '' THEN ' (' || m.quelle_vermerk || ')' ELSE '' END END,
               'erfasst_von', (SELECT u.display_name FROM openexclusa.users u WHERE u.id = m.erstellt_von),
               'eingereicht_von', (SELECT u.display_name FROM openexclusa.users u WHERE u.id = a.eingereicht_von),
               'angenommen_von', (SELECT u.display_name FROM openexclusa.users u WHERE u.id = a.angenommen_von),
               'angenommen', (SELECT jsonb_agg(coalesce(nullif(p.name, ''), p.text) ORDER BY p.reihe) FROM openexclusa.ad_antrag_positionen p
                               WHERE p.antrag_id = a.id AND p.entscheidung = 'angenommen'),
               'gestrichen', (SELECT jsonb_agg(coalesce(nullif(p.name, ''), p.text) || ': ' || p.notiz ORDER BY p.reihe)
                                FROM openexclusa.ad_antrag_positionen p WHERE p.antrag_id = a.id AND p.entscheidung = 'gestrichen')))),
           personalnummer = CASE WHEN personalnummer = '' THEN left(regexp_replace(coalesce(m.daten->>'personalnummer', ''), '[[:cntrl:]]', '', 'g'), 50)
                                 ELSE personalnummer END
     WHERE id = (SELECT x.id FROM openexclusa.ad_protokolle x WHERE x.tenant_id = p_tenant AND x.konto_id = lower(p_konto)
                   AND x.art = 'eintritt' AND x.dms_status <> 'gesendet' AND x.erstellt_am > now() - interval '7 days'
                 ORDER BY x.erstellt_am DESC LIMIT 1);
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_mitteilung(uuid, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_mitteilung(uuid, text, uuid) TO openexclusa_dienst;

-- Wie 0001 bis 0015: Funktionen mit SECURITY DEFINER lesen die Tabellen ohne RLS.
ALTER TABLE openexclusa.ad_mitteilungen NO FORCE ROW LEVEL SECURITY;
ALTER TABLE openexclusa.ad_antrag_positionen NO FORCE ROW LEVEL SECURITY;
ALTER TABLE openexclusa.ad_antrag_verlauf NO FORCE ROW LEVEL SECURITY;

REVOKE ALL ON FUNCTION openexclusa.ad_antrag_einreichen(uuid, jsonb, jsonb, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_einreichen(uuid, jsonb, jsonb, jsonb, text) TO openexclusa_app;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_abgeben(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_abgeben(uuid, text, text) TO openexclusa_app;

-- Einheiten, die OpenExclusa kennt (für die Maske von HR), aus der
-- Datenbank ohne Verbindung zum AD: OUs mit Leitung, Vorlage oder Freigabe
-- „Ändern“ (Katalog: 0017 ergänzt die Quelle).
CREATE FUNCTION openexclusa.ad_mitteilung_einheiten(p_tenant uuid)
    RETURNS TABLE(directory_id uuid, ou_guid bytea, dn text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT ON (x.ou_guid) x.directory_id, x.ou_guid, x.dn FROM (
        SELECT l.directory_id, l.ou_guid, l.dn FROM openexclusa.ad_leitungen l WHERE l.tenant_id = p_tenant
        UNION ALL SELECT v.directory_id, v.ou_guid, v.dn FROM openexclusa.ad_vorlagen v WHERE v.tenant_id = p_tenant AND v.aktiv
        UNION ALL SELECT f.directory_id, f.object_guid, f.dn FROM openexclusa.ad_freigaben f WHERE f.tenant_id = p_tenant AND f.modus = 'schreiben'
    ) x
     WHERE openexclusa.ad_mitteilung_rolle(p_tenant) IS NOT NULL
     ORDER BY x.ou_guid, x.dn
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_einheiten(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_einheiten(uuid) TO openexclusa_app;

-- Für die IT: wer hat erfasst, welcher Antrag gehört dazu.
CREATE FUNCTION openexclusa.ad_mitteilung_namen(p_tenant uuid) RETURNS TABLE(id uuid, von text, antrag_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT m.id, coalesce(u.display_name, ''),
           (SELECT a.id FROM openexclusa.ad_antraege a WHERE a.mitteilung_id = m.id ORDER BY a.erstellt_am DESC LIMIT 1)
      FROM openexclusa.ad_mitteilungen m
      LEFT JOIN openexclusa.users u ON u.id = m.erstellt_von
     WHERE m.tenant_id = p_tenant AND openexclusa.ad_mitteilung_rolle(p_tenant) = 'it'
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_mitteilung_namen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_mitteilung_namen(uuid) TO openexclusa_app;

-- Vorlagen für das Formular der Leitung (gespeicherte DNs, ohne AD): nur für
-- wer am Antrag handeln darf oder die IT.
CREATE FUNCTION openexclusa.ad_antrag_vorlagen(p_antrag uuid)
    RETURNS TABLE(ou_guid bytea, dn text, gueltig_ab date, gruppen bytea[], gruppen_ohne bytea[], abteilung text, titel text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT v.ou_guid, v.dn, v.gueltig_ab, v.gruppen, v.gruppen_ohne, v.abteilung, v.titel
      FROM openexclusa.ad_antraege a
      JOIN openexclusa.ad_vorlagen v ON v.tenant_id = a.tenant_id AND v.aktiv AND (a.directory_id IS NULL OR v.directory_id = a.directory_id)
     WHERE a.id = p_antrag AND (openexclusa.ad_ist_it(a.tenant_id) OR openexclusa.ad_antrag_handelnd(a))
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_vorlagen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_vorlagen(uuid) TO openexclusa_app;

-- Verlauf eines Antrags mit Namen (RLS des Verlaufs gilt mit: interne Notizen
-- nur für die IT).
CREATE FUNCTION openexclusa.ad_antrag_verlauf_liste(p_antrag uuid)
    RETURNS TABLE(art text, text text, sichtbar text, von text, am timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT l.art, l.text, l.sichtbar, coalesce(u.display_name, ''), l.am
      FROM openexclusa.ad_antrag_verlauf l
      JOIN openexclusa.ad_antraege a ON a.id = p_antrag
      LEFT JOIN openexclusa.users u ON u.id = l.von
     WHERE (l.antrag_id = p_antrag OR (l.antrag_id IS NULL AND a.mitteilung_id IS NOT NULL AND l.mitteilung_id = a.mitteilung_id))
       AND (openexclusa.ad_ist_it(a.tenant_id)
            OR (l.sichtbar = 'alle' AND (openexclusa.ad_antrag_handelnd(a)
                                         OR (a.mitteilung_id IS NULL AND a.erstellt_von = openexclusa.current_user_id()))))
     ORDER BY l.id
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_antrag_verlauf_liste(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_antrag_verlauf_liste(uuid) TO openexclusa_app;

-- Mail (Dienst-Rolle): Einstellungen und Angaben zu einem Antrag aus einer
-- Mitteilung, ohne Personalnummer.
CREATE FUNCTION openexclusa.mail_mitteilung_settings(p_tenant uuid) RETURNS TABLE(request_inbox text, on_mitteilung boolean, tenant_name text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT coalesce(m.request_inbox, ''), coalesce(m.on_mitteilung, true), t.name
      FROM openexclusa.tenants t LEFT JOIN openexclusa.tenant_mail m ON m.tenant_id = t.id
     WHERE t.id = p_tenant
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_mitteilung_settings(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_mitteilung_settings(uuid) TO openexclusa_dienst;

CREATE FUNCTION openexclusa.mail_antrag_info(p_antrag uuid)
    RETURNS TABLE(tenant_id uuid, nummer bigint, vorname text, nachname text, beginn text, einheit text, zustaendig text,
                  zustaendig_user uuid, eingereicht_von uuid, erstellt_von uuid, faellig_am date, antwort text, mitteilung_id uuid,
                  gestrichen text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.tenant_id, a.nummer, coalesce(a.daten->>'vorname', ''), coalesce(a.daten->>'nachname', ''), coalesce(a.daten->>'beginn', ''),
           a.ou_dn, a.zustaendig_ou_dn, a.zustaendig_user, a.eingereicht_von, a.erstellt_von, a.faellig_am, a.antwort, a.mitteilung_id,
           coalesce((SELECT string_agg(coalesce(nullif(p.name, ''), p.text) || ': ' || p.notiz, E'\n' ORDER BY p.reihe)
                       FROM openexclusa.ad_antrag_positionen p WHERE p.antrag_id = a.id AND p.entscheidung = 'gestrichen'), '')
      FROM openexclusa.ad_antraege a WHERE a.id = p_antrag
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_antrag_info(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_antrag_info(uuid) TO openexclusa_dienst;

CREATE FUNCTION openexclusa.mail_mitteilung_info(p_id uuid)
    RETURNS TABLE(tenant_id uuid, nummer bigint, vorname text, nachname text, klaerung text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT m.tenant_id, m.nummer, coalesce(m.daten->>'vorname', ''), coalesce(m.daten->>'nachname', ''), m.klaerung
      FROM openexclusa.ad_mitteilungen m WHERE m.id = p_id
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_mitteilung_info(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_mitteilung_info(uuid) TO openexclusa_dienst;
