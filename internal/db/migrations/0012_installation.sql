-- SPDX-License-Identifier: AGPL-3.0-only

-- 0.10.0: Installation ohne Handarbeit, Einrichtung im Browser, HTTPS durch
-- OpenExclusa selbst (ohne Reverse Proxy).
--
-- Drei Dinge gehören der ganzen Installation und haben keine tenant_id: der
-- Zustand der Einrichtung, das HTTPS-Zertifikat und Adresse und Namen in
-- settings. Die Rollen lesen und schreiben sie nur über Funktionen mit eigener
-- Prüfung: die Dienst-Rolle (openexclusa_dienst) für Einrichtung, Laden und
-- Erneuern des Zertifikats, die Sitzungsrolle (openexclusa_app) nur für
-- Änderungen durch einen Betreiber.

-- --- Einrichtung -------------------------------------------------------------

-- Eine Zeile. token_hash = SHA-256 des Einrichtungs-Tokens (das Token selbst
-- steht nur im Link, den `openexclusa installieren` ausgibt). done_at
-- gesetzt = fertig; danach gibt es kein Token mehr und keinen Weg zurück.
CREATE TABLE openexclusa.setup_state (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    token_hash  bytea CHECK (octet_length(token_hash) = 32),
    expires_at  timestamptz,
    done_at     timestamptz,
    CHECK ((token_hash IS NULL) = (expires_at IS NULL)),
    CHECK (done_at IS NULL OR token_hash IS NULL)
);
-- Bestehende Installationen (Hauptmandant vorhanden) gelten als eingerichtet.
INSERT INTO openexclusa.setup_state (done_at)
SELECT CASE WHEN EXISTS (SELECT 1 FROM openexclusa.tenants WHERE parent_id IS NULL) THEN now() END;
ALTER TABLE openexclusa.setup_state ENABLE ROW LEVEL SECURITY;

-- setup_open: Ist die Einrichtung noch offen? (Der Server wählt damit den Modus.)
CREATE FUNCTION openexclusa.setup_open() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT s.done_at IS NULL AND NOT EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.parent_id IS NULL)
      FROM openexclusa.setup_state s
$$;
REVOKE ALL ON FUNCTION openexclusa.setup_open() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.setup_open() TO openexclusa_dienst;

-- setup_check: gültiges, nicht abgelaufenes Token einer offenen Einrichtung?
CREATE FUNCTION openexclusa.setup_check(p_hash bytea) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT coalesce(openexclusa.setup_open() AND s.token_hash = p_hash AND s.expires_at > now(), false)
      FROM openexclusa.setup_state s
$$;
REVOKE ALL ON FUNCTION openexclusa.setup_check(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.setup_check(bytea) TO openexclusa_dienst;

-- --- HTTPS ---------------------------------------------------------------------

-- Eine Zeile. kind: 'einrichtung' (vorläufig, selbstsigniert, nur bis „Fertig“),
-- 'eigene-ca' (eigene Wurzel mit Name Constraints; der Server erneuert das
-- Serverzertifikat selbst) oder 'hochgeladen' (Zertifikat des Betreibers).
-- Private Schlüssel sind mit einem vom Hauptschlüssel abgeleiteten Schlüssel
-- verschlüsselt; wer nur die Datenbank hat, kann damit nichts anfangen.
CREATE TABLE openexclusa.https_material (
    id          boolean PRIMARY KEY DEFAULT true CHECK (id),
    kind        text NOT NULL CHECK (kind IN ('einrichtung', 'eigene-ca', 'hochgeladen')),
    cert_pem    text NOT NULL CHECK (char_length(cert_pem) BETWEEN 100 AND 65536),
    key_enc     bytea NOT NULL CHECK (octet_length(key_enc) BETWEEN 29 AND 16384),
    ca_cert_pem text CHECK (char_length(ca_cert_pem) <= 16384),
    ca_key_enc  bytea CHECK (octet_length(ca_key_enc) <= 16384),
    names       text[] NOT NULL CHECK (cardinality(names) BETWEEN 1 AND 16 AND array_position(names, NULL) IS NULL),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'eigene-ca') = (ca_cert_pem IS NOT NULL AND ca_key_enc IS NOT NULL))
);
ALTER TABLE openexclusa.https_material ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION openexclusa.https_get()
    RETURNS TABLE (kind text, cert_pem text, key_enc bytea, ca_cert_pem text, ca_key_enc bytea, names text[],
                   updated_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT h.kind, h.cert_pem, h.key_enc, h.ca_cert_pem, h.ca_key_enc, h.names, h.updated_at
      FROM openexclusa.https_material h
$$;
REVOKE ALL ON FUNCTION openexclusa.https_get() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.https_get() TO openexclusa_dienst;

-- Vorläufiges Zertifikat für die Einrichtung: nur solange sie offen ist und
-- noch keines gespeichert ist (überschreibt nichts).
CREATE FUNCTION openexclusa.https_setup_init(p_cert text, p_key bytea, p_names text[]) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NOT openexclusa.setup_open() THEN
        RAISE EXCEPTION 'Die Einrichtung ist abgeschlossen.' USING ERRCODE = '42501';
    END IF;
    INSERT INTO openexclusa.https_material (kind, cert_pem, key_enc, names)
    VALUES ('einrichtung', p_cert, p_key, p_names)
    ON CONFLICT (id) DO NOTHING;
    RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.https_setup_init(text, bytea, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.https_setup_init(text, bytea, text[]) TO openexclusa_dienst;

-- Neues Zertifikat (Verwaltung → Installation): nur ein Betreiber.
CREATE FUNCTION openexclusa.https_put(p_kind text, p_cert text, p_key bytea, p_ca_cert text, p_ca_key bytea,
                                       p_names text[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    IF p_kind NOT IN ('eigene-ca', 'hochgeladen') THEN
        RAISE EXCEPTION 'Ungültige Art des Zertifikats.' USING ERRCODE = '22023';
    END IF;
    INSERT INTO openexclusa.https_material (kind, cert_pem, key_enc, ca_cert_pem, ca_key_enc, names, updated_at)
    VALUES (p_kind, p_cert, p_key, p_ca_cert, p_ca_key, p_names, now())
    ON CONFLICT (id) DO UPDATE SET kind = EXCLUDED.kind, cert_pem = EXCLUDED.cert_pem, key_enc = EXCLUDED.key_enc,
        ca_cert_pem = EXCLUDED.ca_cert_pem, ca_key_enc = EXCLUDED.ca_key_enc, names = EXCLUDED.names, updated_at = now();
    PERFORM openexclusa.audit_write(NULL, 'https.geaendert', jsonb_build_object('art', p_kind, 'namen', to_jsonb(p_names)));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.https_put(text, text, bytea, text, bytea, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.https_put(text, text, bytea, text, bytea, text[]) TO openexclusa_app;

-- Erneuerung des Serverzertifikats durch den Server (ohne Person): nur bei
-- eigener Wurzel und nur das Serverzertifikat; Wurzel und Namen bleiben.
-- p_old_cert verhindert, dass eine verspätete Erneuerung ein neueres
-- Zertifikat überschreibt.
CREATE FUNCTION openexclusa.https_renew(p_old_cert text, p_cert text, p_key bytea) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    UPDATE openexclusa.https_material SET cert_pem = p_cert, key_enc = p_key, updated_at = now()
     WHERE kind = 'eigene-ca' AND cert_pem = p_old_cert;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM openexclusa.audit_write(NULL, 'https.erneuert', '{}'::jsonb);
    RETURN true;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.https_renew(text, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.https_renew(text, text, bytea) TO openexclusa_dienst;

-- --- Adresse der Installation --------------------------------------------------

-- base_url: Adresse der Oberfläche (https://<erster Name>), names: alle Namen
-- und IP-Adressen (Zertifikat, erlaubte Ursprünge). Leer = Adresse aus den
-- Startoptionen (OPENEXCLUSA_BASIS_URL, Betrieb hinter einem Reverse Proxy).
ALTER TABLE openexclusa.settings
    ADD COLUMN base_url text CHECK (base_url ~ '^https://[A-Za-z0-9.:\[\]-]{1,253}$'),
    ADD COLUMN names    text[] CHECK (cardinality(names) BETWEEN 1 AND 16 AND array_position(names, NULL) IS NULL);

CREATE FUNCTION openexclusa.runtime_install() RETURNS TABLE (base_url text, names text[])
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT s.base_url, s.names FROM openexclusa.settings s
$$;
REVOKE ALL ON FUNCTION openexclusa.runtime_install() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.runtime_install() TO openexclusa_dienst;

-- Neue Adresse mit neuem Zertifikat (Verwaltung → Installation): nur ein
-- Betreiber. Der Server startet danach neu.
CREATE FUNCTION openexclusa.install_set_address(p_base_url text, p_names text[], p_kind text, p_cert text,
                                                 p_key bytea, p_ca_cert text, p_ca_key bytea) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v_old text;
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    SELECT base_url INTO v_old FROM openexclusa.settings;
    UPDATE openexclusa.settings SET base_url = p_base_url, names = p_names, updated_at = now();
    PERFORM openexclusa.https_put(p_kind, p_cert, p_key, p_ca_cert, p_ca_key, p_names);
    PERFORM openexclusa.audit_write(NULL, 'installation.adresse',
        jsonb_build_object('alt', v_old, 'neu', p_base_url, 'namen', to_jsonb(p_names)));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.install_set_address(text, text[], text, text, bytea, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.install_set_address(text, text[], text, text, bytea, text, bytea) TO openexclusa_app;

-- --- Abschluss der Einrichtung -----------------------------------------------

-- setup_finish legt in einer Transaktion alles an, was die Einrichtung im
-- Browser abgefragt hat: Hauptmandant, ersten Admin (Betreiber, wirksam mit
-- dem zweiten Faktor, den er beim ersten Anmelden einrichtet), Adresse und
-- Zertifikat. Das Token muss gültig sein; danach ist es gelöscht und die
-- Einrichtung geschlossen.
CREATE FUNCTION openexclusa.setup_finish(
    p_hash bytea, p_tenant text, p_email text, p_name text, p_pw_hash text, p_base_url text, p_names text[],
    p_https_kind text, p_cert text, p_key bytea, p_ca_cert text, p_ca_key bytea)
    RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    st openexclusa.setup_state;
    v_tenant uuid;
    v_user uuid;
BEGIN
    SELECT * INTO st FROM openexclusa.setup_state FOR UPDATE;
    LOCK TABLE openexclusa.tenants IN EXCLUSIVE MODE;
    IF st.done_at IS NOT NULL OR st.token_hash IS NULL OR st.token_hash <> p_hash OR st.expires_at <= now()
       OR EXISTS (SELECT 1 FROM openexclusa.tenants WHERE parent_id IS NULL) THEN
        RAISE EXCEPTION 'Der Einrichtungslink ist ungültig oder abgelaufen.' USING ERRCODE = '42501';
    END IF;
    IF p_https_kind NOT IN ('eigene-ca', 'hochgeladen') THEN
        RAISE EXCEPTION 'Ungültige Art des Zertifikats.' USING ERRCODE = '22023';
    END IF;

    INSERT INTO openexclusa.tenants (name) VALUES (btrim(p_tenant)) RETURNING id INTO v_tenant;
    INSERT INTO openexclusa.users (tenant_id, email, display_name, password_hash)
    VALUES (v_tenant, lower(btrim(p_email)), btrim(p_name), p_pw_hash) RETURNING id INTO v_user;
    INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES (v_user, v_tenant, 'admin');
    -- über UPDATE, damit der Trigger es im Audit-Log festhält
    UPDATE openexclusa.users SET platform_operator = true WHERE id = v_user;

    UPDATE openexclusa.settings SET base_url = p_base_url, names = p_names, updated_at = now();
    INSERT INTO openexclusa.https_material (kind, cert_pem, key_enc, ca_cert_pem, ca_key_enc, names, updated_at)
    VALUES (p_https_kind, p_cert, p_key, p_ca_cert, p_ca_key, p_names, now())
    ON CONFLICT (id) DO UPDATE SET kind = EXCLUDED.kind, cert_pem = EXCLUDED.cert_pem, key_enc = EXCLUDED.key_enc,
        ca_cert_pem = EXCLUDED.ca_cert_pem, ca_key_enc = EXCLUDED.ca_key_enc, names = EXCLUDED.names, updated_at = now();

    UPDATE openexclusa.setup_state SET token_hash = NULL, expires_at = NULL, done_at = now();
    PERFORM openexclusa.audit_write(v_tenant, 'installation.eingerichtet',
        jsonb_build_object('admin', lower(btrim(p_email)), 'assistent', true, 'adresse', p_base_url, 'https', p_https_kind));
    RETURN v_tenant;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.setup_finish(bytea, text, text, text, text, text, text[], text, text, bytea, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.setup_finish(bytea, text, text, text, text, text, text[], text, text, bytea, text, bytea)
    TO openexclusa_dienst;

-- Wer mit `openexclusa einrichten` (Shell) einrichtet, schließt die
-- Einrichtung ebenfalls: Trigger auf den ersten Hauptmandanten.
CREATE FUNCTION openexclusa.setup_close_on_root() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NEW.parent_id IS NULL THEN
        UPDATE openexclusa.setup_state SET token_hash = NULL, expires_at = NULL, done_at = coalesce(done_at, now());
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.setup_close_on_root() FROM PUBLIC;
CREATE TRIGGER tenants_setup_close AFTER INSERT ON openexclusa.tenants
    FOR EACH ROW EXECUTE FUNCTION openexclusa.setup_close_on_root();

-- --- Betriebsart im Browser ------------------------------------------------------

-- Betrieb hinter einem Reverse Proxy, im Browser eingestellt (statt
-- OPENEXCLUSA_BASIS_URL in den Startoptionen): öffentliche Adresse, Adresse,
-- auf der der Server lauscht, und Netze der vertrauten Proxies. Leer = HTTPS
-- durch OpenExclusa. Startoptionen gehen vor.
ALTER TABLE openexclusa.settings
    ADD COLUMN proxy_url text CHECK (proxy_url ~ '^https?://[A-Za-z0-9.:\[\]-]{1,253}(/[A-Za-z0-9_-]{1,64})*$'),
    ADD COLUMN proxy_adresse text CHECK (proxy_adresse ~ '^[A-Za-z0-9.:\[\]-]{1,100}:[0-9]{1,5}$'),
    ADD COLUMN vertraute_proxies cidr[] CHECK (cardinality(vertraute_proxies) <= 32);

CREATE FUNCTION openexclusa.runtime_betrieb() RETURNS TABLE (proxy_url text, proxy_adresse text, vertraute_proxies text[])
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT s.proxy_url, s.proxy_adresse, coalesce((SELECT array_agg(n::text) FROM unnest(s.vertraute_proxies) n), '{}')
      FROM openexclusa.settings s
$$;
REVOKE ALL ON FUNCTION openexclusa.runtime_betrieb() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.runtime_betrieb() TO openexclusa_dienst;

CREATE FUNCTION openexclusa.install_set_betrieb(p_url text, p_adresse text, p_proxies cidr[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'Nur für Betreiber.' USING ERRCODE = '42501';
    END IF;
    UPDATE openexclusa.settings SET proxy_url = nullif(p_url, ''), proxy_adresse = nullif(p_adresse, ''),
           vertraute_proxies = p_proxies, updated_at = now();
    PERFORM openexclusa.audit_write(NULL, 'installation.betriebsart',
        jsonb_build_object('proxy_url', p_url, 'adresse', p_adresse, 'vertraute_proxies', to_jsonb(p_proxies::text[])));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.install_set_betrieb(text, text, cidr[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.install_set_betrieb(text, text, cidr[]) TO openexclusa_app;
