-- SPDX-License-Identifier: AGPL-3.0-only

-- 0001: Fundament von OpenExclusa. Mandantenbaum, Konten, Rollen, Anmeldung
-- mit zweitem Faktor, Sitzungen, Audit-Log mit Hash-Kette, Betreiber,
-- Einstellungen, Netzfreigabe, Benennungen, Verzeichnisse (LDAPS, OIDC) mit
-- Freigabe der Anmeldedomänen durch den Betreiber.
--
-- Endstand der Fundament-Objekte aus 33 Migrationen der Produktfamilie,
-- zusammengeführt in eine Datei, ohne die Fachobjekte des Wikis, aus dem es stammt.
-- Rollen am Mandanten: admin (Stammdaten, Konten, Verzeichnis), verwalter
-- (erfassen, ausgeben, Inventur), leser (ansehen und suchen).
--
-- Rollenmodell in PostgreSQL:
--   * Eigentümer: führt die Migrationen aus, besitzt Tabellen und Funktionen,
--     umgeht RLS (für Migrationen und SECURITY-DEFINER-Funktionen). Die
--     Anwendung ist NIE als diese Rolle verbunden.
--   * openexclusa_app: alles im Namen einer Person, für sie gilt RLS.
--   * openexclusa_dienst: nur Anmeldung, Sitzungen, Verzeichnisabgleich und
--     Hintergrundläufe; kein Zugriff auf Tabellen.
--
-- Kontext: Die Anwendung setzt je Transaktion
--   SELECT set_config('app.user_id', '<uuid>', true);
-- Ohne gesetzten Kontext ist nichts sichtbar (fail-closed).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_app') THEN
        RAISE EXCEPTION 'Rolle openexclusa_app fehlt. Bitte vor der Migration anlegen: CREATE ROLE openexclusa_app NOLOGIN;';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_dienst') THEN
        RAISE EXCEPTION 'Rolle openexclusa_dienst fehlt. Bitte vor der Migration anlegen: CREATE ROLE openexclusa_dienst NOLOGIN;';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('openexclusa_app', 'openexclusa_dienst') AND (rolsuper OR rolbypassrls)) THEN
        RAISE EXCEPTION 'Die Rollen openexclusa_app und openexclusa_dienst dürfen weder SUPERUSER noch BYPASSRLS haben.';
    END IF;
END
$$;

REVOKE ALL ON SCHEMA openexclusa FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Tabellen, Schlüssel, Indizes
-- ---------------------------------------------------------------------------

CREATE TABLE openexclusa.audit_log (
    id bigint NOT NULL,
    chain_seq bigint NOT NULL,
    at timestamp with time zone NOT NULL,
    tenant_id uuid,
    actor_user_id uuid,
    action text NOT NULL,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    prev_hash bytea,
    hash bytea NOT NULL,
    CONSTRAINT audit_log_action_check CHECK ((action ~ '^[a-z][a-z0-9_.]{0,63}$'::text)),
    CONSTRAINT audit_log_details_check CHECK ((octet_length((details)::text) <= 8192))
);

CREATE TABLE openexclusa.directories (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    tenant_id uuid NOT NULL,
    kind text DEFAULT 'ldap'::text NOT NULL,
    name text NOT NULL,
    url text NOT NULL,
    ca_pem text,
    bind_dn text NOT NULL,
    bind_pass_enc bytea NOT NULL,
    base_dn text NOT NULL,
    netbios text,
    netbios_status text DEFAULT 'freigegeben'::text NOT NULL,
    nested_groups boolean DEFAULT true NOT NULL,
    email_claim text DEFAULT 'email'::text NOT NULL,
    mfa_required boolean DEFAULT false NOT NULL,
    session_hours integer,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT directories_base_dn_check CHECK ((((char_length(base_dn) >= 1) AND (char_length(base_dn) <= 1000)) AND (base_dn !~ '[[:cntrl:]]'::text))),
    CONSTRAINT directories_bind_dn_check CHECK ((((char_length(bind_dn) >= 3) AND (char_length(bind_dn) <= 1000)) AND (bind_dn !~ '[[:cntrl:]]'::text))),
    CONSTRAINT directories_bind_pass_enc_check CHECK (((octet_length(bind_pass_enc) >= 29) AND (octet_length(bind_pass_enc) <= 2056))),
    CONSTRAINT directories_ca_pem_check CHECK ((char_length(ca_pem) <= 65536)),
    CONSTRAINT directories_email_claim_check CHECK ((email_claim = ANY (ARRAY['email'::text, 'upn'::text, 'preferred_username'::text]))),
    CONSTRAINT directories_kind_check CHECK ((kind = ANY (ARRAY['ldap'::text, 'oidc'::text]))),
    CONSTRAINT directories_name_check CHECK ((((char_length(name) >= 1) AND (char_length(name) <= 100)) AND (name !~ '[[:cntrl:]]'::text))),
    CONSTRAINT directories_netbios_check CHECK ((netbios ~ '^[A-Za-z0-9][A-Za-z0-9-]{0,14}$'::text)),
    CONSTRAINT directories_netbios_status_check CHECK ((netbios_status = ANY (ARRAY['beantragt'::text, 'freigegeben'::text, 'abgelehnt'::text]))),
    CONSTRAINT directories_oidc_check CHECK (((kind = 'ldap'::text) OR ((netbios IS NULL) AND (NOT nested_groups)))),
    CONSTRAINT directories_session_hours_check CHECK (((session_hours >= 1) AND (session_hours <= 12))),
    CONSTRAINT directories_url_check CHECK ((((kind = 'ldap'::text) AND (url ~ '^ldaps?://[A-Za-z0-9.:\[\]-]{1,253}(:[0-9]{1,5})?$'::text)) OR ((kind = 'oidc'::text) AND (url ~ '^https://[A-Za-z0-9.:\[\]-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~%!$&''()*+,;=:@/-]*)?$'::text) AND (char_length(url) <= 760))))
);

CREATE TABLE openexclusa.directory_domains (
    domain text NOT NULL,
    directory_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    status text DEFAULT 'freigegeben'::text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    decided_at timestamp with time zone,
    CONSTRAINT directory_domains_domain_check CHECK ((domain ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'::text)),
    CONSTRAINT directory_domains_status_check CHECK ((status = ANY (ARRAY['beantragt'::text, 'freigegeben'::text, 'abgelehnt'::text])))
);

CREATE TABLE openexclusa.directory_groups (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    directory_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    group_dn text NOT NULL,
    target_kind text NOT NULL,
    target_tenant uuid NOT NULL,
    role text NOT NULL,
    CONSTRAINT directory_groups_check CHECK (((target_kind = 'tenant_role'::text) AND (role = ANY (ARRAY['admin'::text, 'verwalter'::text, 'leser'::text])))),
    CONSTRAINT directory_groups_group_dn_check CHECK ((((char_length(group_dn) >= 1) AND (char_length(group_dn) <= 1000)) AND (group_dn !~ '[[:cntrl:]]'::text))),
    CONSTRAINT directory_groups_target_kind_check CHECK ((target_kind = 'tenant_role'::text))
);

CREATE TABLE openexclusa.labels (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    tenant_id uuid,
    key text NOT NULL,
    lang text NOT NULL,
    one text NOT NULL,
    many text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT labels_check CHECK (((key !~~ 'begriff.%'::text) OR ((many IS NOT NULL) AND (char_length(one) <= 60)))),
    CONSTRAINT labels_check1 CHECK (((key !~~ 'text.%'::text) OR (many IS NULL))),
    CONSTRAINT labels_key_check CHECK ((key = ANY (ARRAY['begriff.mandant'::text, 'begriff.admin'::text, 'begriff.verwalter'::text, 'begriff.leser'::text, 'text.produkt_name'::text, 'text.fusszeile'::text]))),
    CONSTRAINT labels_lang_check CHECK ((lang = ANY (ARRAY['de'::text, 'en'::text]))),
    CONSTRAINT labels_many_check CHECK (((many IS NULL) OR (((char_length(many) >= 1) AND (char_length(many) <= 60)) AND (many !~ '[[:cntrl:]]'::text) AND (many = btrim(many))))),
    CONSTRAINT labels_one_check CHECK ((((char_length(one) >= 1) AND (char_length(one) <= 300)) AND (one !~ '[[:cntrl:]]'::text) AND (one = btrim(one))))
);

CREATE TABLE openexclusa.login_sources (
    user_id uuid NOT NULL,
    source_hash bytea NOT NULL,
    failures integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    last_failed timestamp with time zone,
    last_success timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT login_sources_failures_check CHECK ((failures >= 0)),
    CONSTRAINT login_sources_source_hash_check CHECK ((octet_length(source_hash) = 32))
);

CREATE TABLE openexclusa.recovery_codes (
    user_id uuid NOT NULL,
    code_hash bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used_at timestamp with time zone,
    CONSTRAINT recovery_codes_code_hash_check CHECK ((octet_length(code_hash) = 32))
);

CREATE TABLE openexclusa.role_assignments (
    user_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    role text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    source text DEFAULT 'hand'::text NOT NULL,
    CONSTRAINT role_assignments_role_check CHECK ((role = ANY (ARRAY['admin'::text, 'verwalter'::text, 'leser'::text]))),
    CONSTRAINT role_assignments_source_check CHECK ((source = ANY (ARRAY['hand'::text, 'verzeichnis'::text])))
);

CREATE TABLE openexclusa.sessions (
    token_hash bytea NOT NULL,
    user_id uuid NOT NULL,
    kind text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    idle interval NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    factor_failures integer DEFAULT 0 NOT NULL,
    CONSTRAINT sessions_factor_failures_check CHECK ((factor_failures >= 0)),
    CONSTRAINT sessions_idle_check CHECK ((idle > '00:00:00'::interval)),
    CONSTRAINT sessions_kind_check CHECK ((kind = ANY (ARRAY['voll'::text, 'zweiter_faktor'::text]))),
    CONSTRAINT sessions_token_hash_check CHECK ((octet_length(token_hash) = 32))
);

CREATE TABLE openexclusa.settings (
    id boolean DEFAULT true NOT NULL,
    mfa_policy text DEFAULT 'admins'::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    outbound_networks cidr[] DEFAULT '{}'::cidr[] NOT NULL,
    CONSTRAINT settings_id_check CHECK (id),
    CONSTRAINT settings_mfa_policy_check CHECK ((mfa_policy = ANY (ARRAY['admins'::text, 'alle'::text, 'freiwillig'::text]))),
    CONSTRAINT settings_outbound_networks_check CHECK ((cardinality(outbound_networks) <= 50))
);

CREATE TABLE openexclusa.tenant_closure (
    ancestor uuid NOT NULL,
    descendant uuid NOT NULL,
    depth integer NOT NULL,
    CONSTRAINT tenant_closure_depth_check CHECK ((depth >= 0))
);

CREATE TABLE openexclusa.tenants (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    parent_id uuid,
    name text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT tenants_check CHECK ((parent_id IS DISTINCT FROM id)),
    CONSTRAINT tenants_name_check CHECK ((((char_length(name) >= 1) AND (char_length(name) <= 100)) AND (name !~ '[[:cntrl:]]'::text) AND (name = btrim(name))))
);

CREATE TABLE openexclusa.users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    tenant_id uuid NOT NULL,
    email text NOT NULL,
    display_name text NOT NULL,
    language text DEFAULT 'de'::text NOT NULL,
    password_hash text,
    auth_source text DEFAULT 'lokal'::text NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    platform_operator boolean DEFAULT false NOT NULL,
    totp_secret_enc bytea,
    totp_enabled boolean DEFAULT false NOT NULL,
    totp_last_step bigint DEFAULT 0 NOT NULL,
    failed_logins integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    login_next_slot timestamp with time zone,
    last_login_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    directory_id uuid,
    external_id text,
    synced_at timestamp with time zone,
    directory_disabled boolean DEFAULT false NOT NULL,
    CONSTRAINT users_auth_source_check CHECK ((auth_source = ANY (ARRAY['lokal'::text, 'ldap'::text, 'oidc'::text]))),
    CONSTRAINT users_display_name_check CHECK ((((char_length(display_name) >= 1) AND (char_length(display_name) <= 100)) AND (display_name !~ '[[:cntrl:]]'::text))),
    CONSTRAINT users_email_check CHECK ((((char_length(email) >= 3) AND (char_length(email) <= 254)) AND (email = lower(email)) AND (email ~ '^[^@[:space:][:cntrl:]]+@[^@[:space:][:cntrl:]]+$'::text))),
    CONSTRAINT users_external_id_check CHECK ((char_length(external_id) <= 200)),
    CONSTRAINT users_language_check CHECK ((language = ANY (ARRAY['de'::text, 'en'::text])))
);

ALTER TABLE openexclusa.audit_log ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME openexclusa.audit_log_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

ALTER TABLE ONLY openexclusa.audit_log
    ADD CONSTRAINT audit_log_chain_seq_key UNIQUE (chain_seq);

ALTER TABLE ONLY openexclusa.audit_log
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.directories
    ADD CONSTRAINT directories_id_tenant_id_key UNIQUE (id, tenant_id);

ALTER TABLE ONLY openexclusa.directories
    ADD CONSTRAINT directories_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.directory_domains
    ADD CONSTRAINT directory_domains_pkey PRIMARY KEY (domain, directory_id);

ALTER TABLE ONLY openexclusa.directory_groups
    ADD CONSTRAINT directory_groups_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.labels
    ADD CONSTRAINT labels_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.login_sources
    ADD CONSTRAINT login_sources_pkey PRIMARY KEY (user_id, source_hash);

ALTER TABLE ONLY openexclusa.recovery_codes
    ADD CONSTRAINT recovery_codes_pkey PRIMARY KEY (user_id, code_hash);

ALTER TABLE ONLY openexclusa.role_assignments
    ADD CONSTRAINT role_assignments_pkey PRIMARY KEY (user_id, tenant_id);

ALTER TABLE ONLY openexclusa.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (token_hash);

ALTER TABLE ONLY openexclusa.settings
    ADD CONSTRAINT settings_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.tenant_closure
    ADD CONSTRAINT tenant_closure_pkey PRIMARY KEY (ancestor, descendant);

ALTER TABLE ONLY openexclusa.tenants
    ADD CONSTRAINT tenants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.users
    ADD CONSTRAINT users_email_key UNIQUE (email);

ALTER TABLE ONLY openexclusa.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY openexclusa.audit_log
    ADD CONSTRAINT audit_log_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES openexclusa.tenants(id) ON DELETE RESTRICT;

ALTER TABLE ONLY openexclusa.directories
    ADD CONSTRAINT directories_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES openexclusa.tenants(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.directory_domains
    ADD CONSTRAINT directory_domains_directory_id_tenant_id_fkey FOREIGN KEY (directory_id, tenant_id) REFERENCES openexclusa.directories(id, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.directory_groups
    ADD CONSTRAINT directory_groups_directory_id_tenant_id_fkey FOREIGN KEY (directory_id, tenant_id) REFERENCES openexclusa.directories(id, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.directory_groups
    ADD CONSTRAINT directory_groups_target_tenant_fkey FOREIGN KEY (target_tenant) REFERENCES openexclusa.tenants(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.labels
    ADD CONSTRAINT labels_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES openexclusa.tenants(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.login_sources
    ADD CONSTRAINT login_sources_user_id_fkey FOREIGN KEY (user_id) REFERENCES openexclusa.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.recovery_codes
    ADD CONSTRAINT recovery_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES openexclusa.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.role_assignments
    ADD CONSTRAINT role_assignments_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES openexclusa.tenants(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.role_assignments
    ADD CONSTRAINT role_assignments_user_id_fkey FOREIGN KEY (user_id) REFERENCES openexclusa.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.sessions
    ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES openexclusa.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.tenant_closure
    ADD CONSTRAINT tenant_closure_ancestor_fkey FOREIGN KEY (ancestor) REFERENCES openexclusa.tenants(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.tenant_closure
    ADD CONSTRAINT tenant_closure_descendant_fkey FOREIGN KEY (descendant) REFERENCES openexclusa.tenants(id) ON DELETE CASCADE;

ALTER TABLE ONLY openexclusa.tenants
    ADD CONSTRAINT tenants_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES openexclusa.tenants(id) ON DELETE RESTRICT;

ALTER TABLE ONLY openexclusa.users
    ADD CONSTRAINT users_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES openexclusa.directories(id) ON DELETE SET NULL;

ALTER TABLE ONLY openexclusa.users
    ADD CONSTRAINT users_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES openexclusa.tenants(id) ON DELETE RESTRICT;

CREATE INDEX audit_log_tenant ON openexclusa.audit_log USING btree (tenant_id, at);

CREATE UNIQUE INDEX directories_netbios ON openexclusa.directories USING btree (upper(netbios)) WHERE ((netbios IS NOT NULL) AND (netbios_status = 'freigegeben'::text));

CREATE UNIQUE INDEX directories_tenant_name ON openexclusa.directories USING btree (tenant_id, lower(name));

CREATE UNIQUE INDEX directory_domains_approved ON openexclusa.directory_domains USING btree (domain) WHERE (status = 'freigegeben'::text);

CREATE UNIQUE INDEX directory_groups_unique ON openexclusa.directory_groups USING btree (directory_id, lower(group_dn), target_kind, target_tenant);

CREATE UNIQUE INDEX labels_unique ON openexclusa.labels USING btree (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), key, lang);

CREATE INDEX login_sources_updated ON openexclusa.login_sources USING btree (updated_at);

CREATE INDEX role_assignments_tenant ON openexclusa.role_assignments USING btree (tenant_id);

CREATE INDEX sessions_user ON openexclusa.sessions USING btree (user_id);

CREATE INDEX tenant_closure_descendant ON openexclusa.tenant_closure USING btree (descendant);

CREATE UNIQUE INDEX tenants_single_root ON openexclusa.tenants USING btree ((true)) WHERE (parent_id IS NULL);

CREATE UNIQUE INDEX tenants_unique_name ON openexclusa.tenants USING btree (parent_id, lower(name));

CREATE UNIQUE INDEX users_external ON openexclusa.users USING btree (directory_id, external_id) WHERE (directory_id IS NOT NULL);

CREATE INDEX users_tenant ON openexclusa.users USING btree (tenant_id);

-- Einstellungen der Installation: genau eine Zeile.
INSERT INTO openexclusa.settings DEFAULT VALUES;

-- ---------------------------------------------------------------------------
-- Funktionen (Kontext, Rechte, Anmeldung, Sitzungen, Audit, Verzeichnis)
-- ---------------------------------------------------------------------------

CREATE FUNCTION openexclusa.current_user_id() RETURNS uuid
    LANGUAGE plpgsql STABLE
    AS $$
DECLARE
    v text := current_setting('app.user_id', true);
BEGIN
    IF v IS NULL OR v = '' THEN
        RETURN NULL;
    END IF;
    RETURN v::uuid;
END
$$;

CREATE FUNCTION openexclusa.tenants_with_role(roles text[]) RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT c.descendant
      FROM openexclusa.role_assignments r
      JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
      JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id
     WHERE r.user_id = openexclusa.current_user_id()
       AND r.role = ANY (roles)
$$;

CREATE FUNCTION openexclusa.admin_tenants() RETURNS SETOF uuid
    LANGUAGE sql STABLE
    AS $$
    SELECT openexclusa.tenants_with_role(ARRAY['admin'])
$$;

CREATE FUNCTION openexclusa.audit_auth(p_user uuid, p_action text, p_details jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF p_action NOT IN ('anmeldung.erfolg', 'anmeldung.fehlgeschlagen', 'anmeldung.gesperrt',
                        'abmeldung', 'zweifaktor.eingerichtet', 'passwort.geaendert',
                        'zweifaktor.code_verwendet', 'zweifaktor.codes_erzeugt', 'bestaetigung.fehlgeschlagen') THEN
        RAISE EXCEPTION 'unbekannte Anmeldeaktion %', p_action;
    END IF;
    INSERT INTO openexclusa.audit_log (tenant_id, action, details)
    SELECT u.tenant_id, p_action, coalesce(p_details, '{}'::jsonb)
      FROM openexclusa.users u WHERE u.id = p_user;
END
$$;

CREATE FUNCTION openexclusa.audit_entry_hash(e openexclusa.audit_log) RETURNS bytea
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT sha256(
        coalesce(e.prev_hash, '\x'::bytea) ||
        convert_to(concat_ws('|',
            e.chain_seq,
            to_char(e.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
            coalesce(e.tenant_id::text, '-'),
            coalesce(e.actor_user_id::text, '-'),
            e.action,
            e.details::text), 'UTF8'))
$$;

CREATE FUNCTION openexclusa.audit_before_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('openexclusa.audit_log'));
    -- Wer handelt, bestimmt die Datenbank aus dem Kontext, nie die Anfrage.
    NEW.actor_user_id := openexclusa.current_user_id();
    NEW.at := clock_timestamp();
    SELECT a.chain_seq + 1, a.hash INTO NEW.chain_seq, NEW.prev_hash
      FROM openexclusa.audit_log a ORDER BY a.chain_seq DESC LIMIT 1;
    IF NEW.chain_seq IS NULL THEN
        NEW.chain_seq := 1;
        NEW.prev_hash := NULL;
    END IF;
    NEW.hash := openexclusa.audit_entry_hash(NEW);
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.audit_immutable() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'Das Audit-Log ist unveränderlich.';
END
$$;

CREATE FUNCTION openexclusa.audit_verify() RETURNS bigint
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    e        openexclusa.audit_log;
    expected bigint := 1;
    prev     bytea := NULL;
BEGIN
    FOR e IN SELECT * FROM openexclusa.audit_log ORDER BY chain_seq LOOP
        IF e.chain_seq <> expected
           OR e.prev_hash IS DISTINCT FROM prev
           OR e.hash <> openexclusa.audit_entry_hash(e) THEN
            RETURN e.chain_seq;
        END IF;
        prev := e.hash;
        expected := expected + 1;
    END LOOP;
    RETURN NULL;
END
$$;

CREATE FUNCTION openexclusa.audit_write(p_tenant uuid, p_action text, p_details jsonb) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    INSERT INTO openexclusa.audit_log (tenant_id, action, details)
    VALUES (p_tenant, p_action, coalesce(p_details, '{}'::jsonb))
$$;

CREATE FUNCTION openexclusa.auth_2fa_reset(p_email text) RETURNS boolean
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v_user   uuid;
    v_tenant uuid;
    v_had    boolean;
BEGIN
    SELECT u.id, u.tenant_id, u.totp_enabled INTO v_user, v_tenant, v_had
      FROM openexclusa.users u WHERE u.email = lower(btrim(p_email));
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    UPDATE openexclusa.users SET totp_enabled = false, totp_secret_enc = NULL, totp_last_step = 0 WHERE id = v_user;
    DELETE FROM openexclusa.recovery_codes WHERE user_id = v_user;
    DELETE FROM openexclusa.sessions WHERE user_id = v_user;
    INSERT INTO openexclusa.audit_log (tenant_id, action, details)
    VALUES (v_tenant, 'zweifaktor.zurueckgesetzt', jsonb_build_object('benutzer', v_user, 'quelle', 'shell'));
    RETURN v_had;
END
$$;

CREATE FUNCTION openexclusa.auth_login_failed(p_user uuid, p_source bytea) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF octet_length(p_source) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'ungültige Quelle';
    END IF;
    UPDATE openexclusa.users SET failed_logins = failed_logins + 1 WHERE id = p_user;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO openexclusa.login_sources AS s (user_id, source_hash, failures, last_failed, updated_at)
    VALUES (p_user, p_source, 1, now(), now())
    ON CONFLICT (user_id, source_hash) DO UPDATE
       SET failures = s.failures + 1,
           last_failed = now(),
           updated_at = now(),
           locked_until = CASE
               WHEN s.failures + 1 >= 5 THEN
                   now() + least(interval '60 minutes',
                                 interval '1 minute' * power(2, least(s.failures + 1 - 5, 10)))
               ELSE s.locked_until END;
    -- Verdrängt werden nur Quellen ohne Sperre und ohne Erfolg (höchstens 100).
    DELETE FROM openexclusa.login_sources s
     WHERE s.user_id = p_user
       AND s.last_success IS NULL
       AND (s.locked_until IS NULL OR s.locked_until <= now())
       AND s.source_hash NOT IN (SELECT x.source_hash FROM openexclusa.login_sources x
                                  WHERE x.user_id = p_user AND x.last_success IS NULL
                                    AND (x.locked_until IS NULL OR x.locked_until <= now())
                                  ORDER BY x.updated_at DESC LIMIT 100);
    DELETE FROM openexclusa.login_sources WHERE updated_at < now() - interval '90 days';
END
$$;

CREATE FUNCTION openexclusa.auth_login_gate(p_user uuid, p_source bytea) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v_src  openexclusa.login_sources;
    v_n    integer;
    v_slot timestamptz;
    v_step interval;
    v_wait interval;
BEGIN
    IF octet_length(p_source) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'ungültige Quelle';
    END IF;
    SELECT * INTO v_src FROM openexclusa.login_sources WHERE user_id = p_user AND source_hash = p_source;
    IF v_src.locked_until > now() THEN
        RETURN -1;
    END IF;
    IF v_src.last_success > now() - interval '90 days' THEN
        RETURN 0;
    END IF;
    SELECT u.failed_logins, u.login_next_slot INTO v_n, v_slot FROM openexclusa.users u WHERE u.id = p_user FOR UPDATE;
    IF NOT FOUND OR v_n < 5 THEN
        RETURN 0;
    END IF;
    v_step := least(interval '15 seconds', interval '1 second' * power(2, least(v_n - 5, 10)));
    v_slot := greatest(now(), coalesce(v_slot, now()));
    v_wait := v_slot - now();
    IF v_wait > interval '30 seconds' THEN
        RETURN -2;
    END IF;
    UPDATE openexclusa.users SET login_next_slot = v_slot + v_step WHERE id = p_user;
    RETURN ceil(extract(epoch FROM v_wait) * 1000)::integer;
END
$$;

CREATE FUNCTION openexclusa.auth_factor_gate(p_user uuid, p_source bytea) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v_wait integer;
BEGIN
    -- Ordnet alle Versuche eines Kontos hintereinander, auch die aus bekannten
    -- Quellen, die auth_login_gate ohne Sperre durchlässt.
    PERFORM 1 FROM openexclusa.users u WHERE u.id = p_user FOR UPDATE;
    v_wait := openexclusa.auth_login_gate(p_user, p_source);
    IF v_wait >= 0 THEN
        PERFORM openexclusa.auth_login_failed(p_user, p_source);
    END IF;
    RETURN v_wait;
END
$$;

CREATE FUNCTION openexclusa.auth_login_succeeded(p_user uuid, p_source bytea) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF octet_length(p_source) IS DISTINCT FROM 32 THEN
        RAISE EXCEPTION 'ungültige Quelle';
    END IF;
    UPDATE openexclusa.users SET failed_logins = 0, locked_until = NULL, login_next_slot = NULL,
           last_login_at = now() WHERE id = p_user;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO openexclusa.login_sources AS s (user_id, source_hash, last_success, updated_at)
    VALUES (p_user, p_source, now(), now())
    ON CONFLICT (user_id, source_hash) DO UPDATE
       SET failures = 0, locked_until = NULL, last_success = now(), updated_at = now();
END
$$;

CREATE FUNCTION openexclusa.auth_lookup(p_email text) RETURNS TABLE(user_id uuid, password_hash text, disabled boolean, totp_enabled boolean, locked_until timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT u.id, CASE WHEN u.directory_id IS NULL THEN u.password_hash END, u.disabled, u.totp_enabled, u.locked_until
      FROM openexclusa.users u
     WHERE u.email = lower(btrim(p_email))
$$;

CREATE FUNCTION openexclusa.require_self(p_user uuid) RETURNS void
    LANGUAGE plpgsql STABLE
    AS $$
BEGIN
    IF p_user IS NULL OR p_user IS DISTINCT FROM openexclusa.current_user_id() THEN
        RAISE EXCEPTION 'nur für den angemeldeten Benutzer selbst' USING ERRCODE = '42501';
    END IF;
END
$$;

CREATE FUNCTION openexclusa.auth_recovery_left(p_user uuid) RETURNS integer
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    RETURN (SELECT count(*) FROM openexclusa.recovery_codes WHERE user_id = p_user AND used_at IS NULL);
END
$$;

CREATE FUNCTION openexclusa.auth_recovery_set(p_user uuid, p_hashes bytea[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    IF coalesce(array_length(p_hashes, 1), 0) <> 10
       OR EXISTS (SELECT 1 FROM unnest(p_hashes) h WHERE octet_length(h) IS DISTINCT FROM 32)
       OR (SELECT count(DISTINCT h) FROM unnest(p_hashes) h) <> 10 THEN
        RAISE EXCEPTION 'genau zehn verschiedene Codes' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM openexclusa.users u WHERE u.id = p_user AND u.totp_enabled) THEN
        RAISE EXCEPTION 'Zwei-Faktor ist nicht eingerichtet' USING ERRCODE = '55000';
    END IF;
    DELETE FROM openexclusa.recovery_codes WHERE user_id = p_user;
    INSERT INTO openexclusa.recovery_codes (user_id, code_hash) SELECT p_user, h FROM unnest(p_hashes) h;
END
$$;

CREATE FUNCTION openexclusa.auth_recovery_use(p_user uuid, p_hash bytea) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    UPDATE openexclusa.recovery_codes SET used_at = now()
     WHERE user_id = p_user AND code_hash = p_hash AND used_at IS NULL
       AND EXISTS (SELECT 1 FROM openexclusa.users u WHERE u.id = p_user AND u.totp_enabled);
    IF NOT FOUND THEN
        RETURN -1;
    END IF;
    RETURN (SELECT count(*) FROM openexclusa.recovery_codes WHERE user_id = p_user AND used_at IS NULL);
END
$$;

CREATE FUNCTION openexclusa.user_manageable(p_user uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT openexclusa.current_user_id() IS NOT NULL
       AND EXISTS (SELECT 1 FROM openexclusa.users u
                    WHERE u.id = p_user
                      AND u.tenant_id IN (SELECT openexclusa.admin_tenants()))
       AND NOT EXISTS (SELECT 1 FROM openexclusa.role_assignments r
                        WHERE r.user_id = p_user
                          AND r.tenant_id NOT IN (SELECT openexclusa.admin_tenants()))
$$;

CREATE FUNCTION openexclusa.auth_set_password(p_user uuid, p_hash text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $_$
BEGIN
    IF p_hash IS NULL OR p_hash !~ '^\$argon2id\$v=19\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$' THEN
        RAISE EXCEPTION 'ungültiges Passwort-Hash-Format';
    END IF;
    IF p_user IS DISTINCT FROM openexclusa.current_user_id() THEN
        IF NOT openexclusa.user_manageable(p_user) THEN
            RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
        END IF;
        -- Ein halb eingerichteter zweiter Faktor gilt nach dem Zurücksetzen nicht mehr.
        UPDATE openexclusa.users SET password_hash = p_hash,
               totp_secret_enc = CASE WHEN totp_enabled THEN totp_secret_enc END
         WHERE id = p_user;
        RETURN;
    END IF;
    UPDATE openexclusa.users SET password_hash = p_hash WHERE id = p_user;
END
$_$;

CREATE FUNCTION openexclusa.auth_source_locked(p_user uuid, p_source bytea) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT EXISTS (SELECT 1 FROM openexclusa.login_sources s
                    WHERE s.user_id = p_user AND s.source_hash = p_source AND s.locked_until > now())
$$;

CREATE FUNCTION openexclusa.auth_state(p_user uuid) RETURNS TABLE(disabled boolean, totp_enabled boolean, locked_until timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT u.disabled, u.totp_enabled, u.locked_until FROM openexclusa.users u WHERE u.id = p_user
$$;

CREATE FUNCTION openexclusa.auth_totp_begin(p_user uuid, p_secret_enc bytea) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    UPDATE openexclusa.users SET totp_secret_enc = p_secret_enc
     WHERE id = p_user AND NOT totp_enabled;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Zwei-Faktor ist bereits eingerichtet' USING ERRCODE = '55000';
    END IF;
END
$$;

CREATE FUNCTION openexclusa.auth_totp_enable(p_user uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    UPDATE openexclusa.users SET totp_enabled = true
     WHERE id = p_user AND totp_secret_enc IS NOT NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'kein Zwei-Faktor-Geheimnis hinterlegt' USING ERRCODE = '55000';
    END IF;
END
$$;

CREATE FUNCTION openexclusa.auth_totp_get(p_user uuid) RETURNS TABLE(secret_enc bytea, enabled boolean, last_step bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    RETURN QUERY SELECT u.totp_secret_enc, u.totp_enabled, u.totp_last_step
                   FROM openexclusa.users u WHERE u.id = p_user;
END
$$;

CREATE FUNCTION openexclusa.auth_totp_use_step(p_user uuid, p_step bigint) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    PERFORM openexclusa.require_self(p_user);
    UPDATE openexclusa.users SET totp_last_step = p_step
     WHERE id = p_user AND p_step > totp_last_step;
    RETURN FOUND;
END
$$;

CREATE FUNCTION openexclusa.auth_unlock(p_email text) RETURNS integer
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v_user   uuid;
    v_tenant uuid;
    v_n      integer;
BEGIN
    SELECT u.id, u.tenant_id INTO v_user, v_tenant FROM openexclusa.users u WHERE u.email = lower(btrim(p_email));
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT count(*) INTO v_n FROM openexclusa.login_sources WHERE user_id = v_user AND locked_until > now();
    DELETE FROM openexclusa.login_sources WHERE user_id = v_user AND last_success IS NULL;
    UPDATE openexclusa.login_sources SET failures = 0, locked_until = NULL, updated_at = now() WHERE user_id = v_user;
    UPDATE openexclusa.users SET failed_logins = 0, locked_until = NULL, login_next_slot = NULL WHERE id = v_user;
    INSERT INTO openexclusa.audit_log (tenant_id, action, details)
    VALUES (v_tenant, 'konto.entsperrt', jsonb_build_object('benutzer', v_user, 'quelle', 'shell', 'sperren', v_n));
    RETURN v_n;
END
$$;

CREATE FUNCTION openexclusa.directories_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'verzeichnis.angelegt',
            jsonb_build_object('anbindung', NEW.id, 'name', NEW.name, 'art', NEW.kind, 'adresse', NEW.url));
        RETURN NEW;
    ELSIF TG_OP = 'UPDATE' THEN
        IF (NEW.name, NEW.url, NEW.bind_dn, NEW.base_dn, NEW.ca_pem, NEW.netbios, NEW.nested_groups, NEW.email_claim,
            NEW.mfa_required, NEW.session_hours, NEW.enabled, NEW.bind_pass_enc)
           IS DISTINCT FROM (OLD.name, OLD.url, OLD.bind_dn, OLD.base_dn, OLD.ca_pem, OLD.netbios, OLD.nested_groups,
            OLD.email_claim, OLD.mfa_required, OLD.session_hours, OLD.enabled, OLD.bind_pass_enc) THEN
            PERFORM openexclusa.audit_write(NEW.tenant_id, 'verzeichnis.geaendert',
                jsonb_build_object('anbindung', NEW.id, 'name', NEW.name, 'adresse', NEW.url, 'aktiv', NEW.enabled,
                                   'zwei_faktor', NEW.mfa_required, 'geheimnis_neu', NEW.bind_pass_enc IS DISTINCT FROM OLD.bind_pass_enc));
        END IF;
        RETURN NEW;
    END IF;
    -- Löschen: Konten als „vom Verzeichnis gesperrt“ markieren, Sitzungen enden.
    UPDATE openexclusa.users SET disabled = true, directory_disabled = true WHERE directory_id = OLD.id AND NOT disabled;
    DELETE FROM openexclusa.sessions WHERE user_id IN (SELECT id FROM openexclusa.users WHERE directory_id = OLD.id);
    PERFORM openexclusa.audit_write(OLD.tenant_id, 'verzeichnis.geloescht', jsonb_build_object('anbindung', OLD.id, 'name', OLD.name));
    RETURN OLD;
END
$$;

CREATE FUNCTION openexclusa.directories_netbios_claim() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND upper(NEW.netbios) IS NOT DISTINCT FROM upper(OLD.netbios) THEN
        NEW.netbios_status := coalesce(nullif(current_setting('openexclusa.netbios_entscheid', true), ''), OLD.netbios_status);
        RETURN NEW;
    END IF;
    IF NEW.netbios IS NULL OR (SELECT t.parent_id FROM openexclusa.tenants t WHERE t.id = NEW.tenant_id) IS NULL THEN
        NEW.netbios_status := 'freigegeben';
    ELSE
        NEW.netbios_status := 'beantragt';
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'netbios.beantragt',
            jsonb_build_object('verzeichnis', NEW.id, 'netbios', NEW.netbios));
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.directory_domain_list(p_directory uuid) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT dd.domain FROM openexclusa.directory_domains dd WHERE dd.directory_id = p_directory AND dd.status = 'freigegeben'
$$;

CREATE FUNCTION openexclusa.directory_domains_claim() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    NEW.requested_at := now();
    NEW.decided_at := NULL;
    IF (SELECT t.parent_id FROM openexclusa.tenants t WHERE t.id = NEW.tenant_id) IS NULL THEN
        NEW.status := 'freigegeben';
        NEW.decided_at := now();
    ELSE
        NEW.status := 'beantragt';
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'domaene.beantragt',
            jsonb_build_object('verzeichnis', NEW.directory_id, 'domaene', NEW.domain));
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.directory_for_login(p_domain text, p_netbios text) RETURNS TABLE(id uuid, tenant_id uuid, url text, ca_pem text, bind_dn text, bind_pass_enc bytea, base_dn text, nested_groups boolean, kind text, email_claim text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT d.id, d.tenant_id, d.url, d.ca_pem, d.bind_dn, d.bind_pass_enc, d.base_dn, d.nested_groups, d.kind, d.email_claim
      FROM openexclusa.directories d
     WHERE d.enabled
       AND ((p_domain IS NOT NULL AND d.id = (SELECT dd.directory_id FROM openexclusa.directory_domains dd
                                               WHERE dd.domain = lower(p_domain) AND dd.status = 'freigegeben'))
         OR (p_netbios IS NOT NULL AND upper(d.netbios) = upper(p_netbios) AND d.netbios_status = 'freigegeben'))
     LIMIT 1
$$;

CREATE FUNCTION openexclusa.directory_group_names(p_directory uuid) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT g.group_dn FROM openexclusa.directory_groups g WHERE g.directory_id = p_directory
$$;

CREATE FUNCTION openexclusa.directory_groups_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.directory_groups;
BEGIN
    r := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    PERFORM openexclusa.audit_write(r.tenant_id,
        CASE TG_OP WHEN 'DELETE' THEN 'verzeichnis.gruppe_entfernt' ELSE 'verzeichnis.gruppe_zugeordnet' END,
        jsonb_build_object('anbindung', r.directory_id, 'gruppe', r.group_dn, 'art', r.target_kind,
                           'mandant', r.target_tenant, 'rolle', r.role));
    RETURN r;
END
$$;

CREATE FUNCTION openexclusa.directory_groups_check() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM openexclusa.tenant_closure c WHERE c.ancestor = NEW.tenant_id AND c.descendant = NEW.target_tenant) THEN
        RAISE EXCEPTION 'Der Mandant liegt nicht unter dem Mandanten der Anbindung.' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'INSERT' AND (SELECT count(*) FROM openexclusa.directory_groups WHERE directory_id = NEW.directory_id) >= 200 THEN
        RAISE EXCEPTION 'Höchstens 200 Gruppen je Anbindung.' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.directory_oidc(p_directory uuid) RETURNS TABLE(id uuid, tenant_id uuid, url text, ca_pem text, bind_dn text, bind_pass_enc bytea, base_dn text, nested_groups boolean, email_claim text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT d.id, d.tenant_id, d.url, d.ca_pem, d.bind_dn, d.bind_pass_enc, d.base_dn, d.nested_groups, d.email_claim
      FROM openexclusa.directories d WHERE d.id = p_directory AND d.enabled AND d.kind = 'oidc'
$$;

CREATE FUNCTION openexclusa.directory_secret(p_directory uuid) RETURNS bytea
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT d.bind_pass_enc FROM openexclusa.directories d
     WHERE d.id = p_directory AND d.tenant_id IN (SELECT openexclusa.admin_tenants())
$$;

CREATE FUNCTION openexclusa.directory_source_guard() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF openexclusa.current_user_id() IS NULL OR pg_trigger_depth() > 1 THEN
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END IF;
    IF (TG_OP <> 'INSERT' AND OLD.source = 'verzeichnis') OR (TG_OP <> 'DELETE' AND NEW.source = 'verzeichnis') THEN
        RAISE EXCEPTION 'Diese Zuweisung kommt aus dem Verzeichnis (Gruppen der Anbindung).' USING ERRCODE = '23514';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$$;

CREATE FUNCTION openexclusa.directory_sync_list() RETURNS TABLE(id uuid, tenant_id uuid, url text, ca_pem text, bind_dn text, bind_pass_enc bytea, base_dn text, nested_groups boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT d.id, d.tenant_id, d.url, d.ca_pem, d.bind_dn, d.bind_pass_enc, d.base_dn, d.nested_groups
      FROM openexclusa.directories d WHERE d.enabled AND d.kind = 'ldap'
$$;

CREATE FUNCTION openexclusa.directory_user_gone(p_user uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF openexclusa.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Der Abgleich läuft ohne Benutzerkontext.' USING ERRCODE = '42501';
    END IF;
    UPDATE openexclusa.users SET disabled = true, directory_disabled = true WHERE id = p_user AND directory_id IS NOT NULL AND NOT disabled;
    IF FOUND THEN
        DELETE FROM openexclusa.sessions WHERE user_id = p_user;
        PERFORM openexclusa.audit_write(u.tenant_id, 'verzeichnis.konto_gesperrt',
            jsonb_build_object('konto', u.email, 'grund', 'im Verzeichnis nicht mehr gefunden'))
          FROM openexclusa.users u WHERE u.id = p_user;
    END IF;
END
$$;

CREATE FUNCTION openexclusa.directory_user_sync(p_directory uuid, p_external text, p_email text, p_name text, p_groups text[], p_active boolean) RETURNS uuid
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
               (array_agg(h.role ORDER BY CASE h.role WHEN 'admin' THEN 1 WHEN 'verwalter' THEN 2 ELSE 3 END))[1] AS r
          FROM (SELECT g.* FROM openexclusa.directory_groups g WHERE g.directory_id = p_directory AND lower(g.group_dn) = ANY (SELECT lower(x) FROM unnest(p_groups) x)) h WHERE h.target_kind = 'tenant_role' GROUP BY h.target_tenant) s;
    v_any := v_roles <> '[]'::jsonb;

    SELECT id, disabled INTO v_user, v_disabled FROM openexclusa.users WHERE directory_id = p_directory AND external_id = p_external;
    IF v_user IS NULL THEN
        IF NOT p_active OR NOT v_any THEN
            RETURN NULL;
        END IF;
        -- Konto einer gelöschten Anbindung desselben Mandanten übernehmen (nur
        -- Verzeichniskonten ohne Passwort, nie lokale Konten).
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
        -- Das Verzeichnis geht vor: eine Zuweisung von Hand für dasselbe Ziel wird ersetzt.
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

CREATE FUNCTION openexclusa.directory_users(p_directory uuid) RETURNS TABLE(user_id uuid, external_id text, email text, disabled boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT u.id, u.external_id, u.email, u.disabled FROM openexclusa.users u WHERE u.directory_id = p_directory
$$;

CREATE FUNCTION openexclusa.visible_tenants() RETURNS SETOF uuid
    LANGUAGE sql STABLE
    AS $$
    SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])
$$;

CREATE FUNCTION openexclusa.effective_labels(p_tenant uuid, p_lang text) RETURNS TABLE(key text, one text, many text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    WITH path AS (
        SELECT c.ancestor AS tenant_id, c.depth
          FROM openexclusa.tenant_closure c
         WHERE c.descendant = p_tenant
           AND p_tenant IN (SELECT openexclusa.visible_tenants() UNION SELECT openexclusa.admin_tenants())
    )
    SELECT DISTINCT ON (l.key) l.key, l.one, l.many
      FROM openexclusa.labels l
      LEFT JOIN path p ON p.tenant_id = l.tenant_id
     WHERE l.lang = p_lang AND (l.tenant_id IS NULL OR p.tenant_id IS NOT NULL)
     ORDER BY l.key, CASE WHEN l.tenant_id IS NULL THEN 1000 ELSE p.depth END
$$;

CREATE FUNCTION openexclusa.is_platform_operator() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT EXISTS (
        SELECT 1 FROM openexclusa.users u JOIN openexclusa.tenants t ON t.id = u.tenant_id
         WHERE u.id = openexclusa.current_user_id() AND u.platform_operator
           AND NOT u.disabled AND u.totp_enabled AND t.parent_id IS NULL)
$$;

CREATE FUNCTION openexclusa.is_root_admin() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT EXISTS (
        SELECT 1 FROM openexclusa.tenants t
         WHERE t.parent_id IS NULL AND t.id IN (SELECT openexclusa.admin_tenants()))
$$;

CREATE FUNCTION openexclusa.labels_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.labels;
BEGIN
    r := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    IF TG_OP = 'DELETE' AND r.tenant_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.id = r.tenant_id) THEN
        RETURN NULL;
    END IF;
    PERFORM openexclusa.audit_write(r.tenant_id,
        CASE TG_OP WHEN 'DELETE' THEN 'benennung.zurueckgesetzt' ELSE 'benennung.geaendert' END,
        jsonb_build_object('schluessel', r.key, 'sprache', r.lang, 'text', CASE WHEN TG_OP <> 'DELETE' THEN r.one END,
                           'mehrzahl', CASE WHEN TG_OP <> 'DELETE' THEN r.many END));
    RETURN NULL;
END
$$;

CREATE FUNCTION openexclusa.login_claim_decide(p_directory uuid, p_kind text, p_value text, p_approve boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v_tenant uuid;
    v_status text := CASE WHEN p_approve THEN 'freigegeben' ELSE 'abgelehnt' END;
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'nur der Betreiber' USING ERRCODE = '42501';
    END IF;
    IF p_kind = 'domaene' THEN
        UPDATE openexclusa.directory_domains SET status = v_status, decided_at = now()
         WHERE directory_id = p_directory AND domain = lower(p_value)
        RETURNING tenant_id INTO v_tenant;
    ELSIF p_kind = 'netbios' THEN
        -- Der Trigger setzt den Zustand bei unverändertem Namen zurück; hier
        -- ausdrücklich über die Hilfsvariable.
        PERFORM set_config('openexclusa.netbios_entscheid', v_status, true);
        UPDATE openexclusa.directories SET netbios_status = v_status
         WHERE id = p_directory AND upper(netbios) = upper(p_value)
        RETURNING tenant_id INTO v_tenant;
        PERFORM set_config('openexclusa.netbios_entscheid', '', true);
    ELSE
        RAISE EXCEPTION 'Art: domaene oder netbios' USING ERRCODE = '22023';
    END IF;
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'Antrag nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    PERFORM openexclusa.audit_write(v_tenant, CASE WHEN p_kind = 'domaene' THEN 'domaene.' ELSE 'netbios.' END
                      || CASE WHEN p_approve THEN 'freigegeben' ELSE 'abgelehnt' END,
            jsonb_build_object('verzeichnis', p_directory, 'wert', p_value));
END
$$;

CREATE FUNCTION openexclusa.login_claims() RETURNS TABLE(directory_id uuid, directory_name text, tenant_name text, kind text, value text, status text, requested_at timestamp with time zone, conflict boolean)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'nur der Betreiber' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    SELECT d.id, d.name, t.name, 'domaene'::text, dd.domain, dd.status, dd.requested_at,
           EXISTS (SELECT 1 FROM openexclusa.directory_domains x
                    WHERE x.domain = dd.domain AND x.status = 'freigegeben' AND x.directory_id <> dd.directory_id)
      FROM openexclusa.directory_domains dd
      JOIN openexclusa.directories d ON d.id = dd.directory_id
      JOIN openexclusa.tenants t ON t.id = d.tenant_id
     WHERE dd.status <> 'freigegeben' OR t.parent_id IS NOT NULL
    UNION ALL
    SELECT d.id, d.name, t.name, 'netbios'::text, d.netbios, d.netbios_status, d.updated_at,
           EXISTS (SELECT 1 FROM openexclusa.directories x
                    WHERE upper(x.netbios) = upper(d.netbios) AND x.netbios_status = 'freigegeben' AND x.id <> d.id)
      FROM openexclusa.directories d
      JOIN openexclusa.tenants t ON t.id = d.tenant_id
     WHERE d.netbios IS NOT NULL AND (d.netbios_status <> 'freigegeben' OR t.parent_id IS NOT NULL)
     ORDER BY 6, 3, 2, 5;
END
$$;

CREATE FUNCTION openexclusa.mfa_required_for(p_user uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    WITH x AS (
        SELECT u.id, u.platform_operator, u.directory_id,
               coalesce((SELECT d.mfa_required FROM openexclusa.directories d WHERE d.id = u.directory_id), false) AS dir_mfa,
               (SELECT s.mfa_policy FROM openexclusa.settings s) AS policy,
               EXISTS (SELECT 1 FROM openexclusa.role_assignments r WHERE r.user_id = u.id AND r.role IN ('admin', 'verwalter')) AS lead
          FROM openexclusa.users u WHERE u.id = p_user)
    SELECT CASE
        WHEN platform_operator OR dir_mfa THEN true
        WHEN policy = 'freiwillig' THEN false
        WHEN directory_id IS NOT NULL THEN lead
        WHEN policy = 'alle' THEN true
        ELSE lead
    END FROM x
$$;

CREATE FUNCTION openexclusa.my_tenant_roles() RETURNS TABLE(tenant_id uuid, role text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT c.descendant,
           (array_agg(r.role ORDER BY CASE r.role WHEN 'admin' THEN 1 WHEN 'verwalter' THEN 2 ELSE 3 END))[1]
      FROM openexclusa.role_assignments r
      JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
      JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id
     WHERE r.user_id = openexclusa.current_user_id()
     GROUP BY c.descendant
$$;

CREATE FUNCTION openexclusa.outbound_networks() RETURNS cidr[]
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT outbound_networks FROM openexclusa.settings
$$;

CREATE FUNCTION openexclusa.require_admin(p_tenant uuid) RETURNS void
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF p_tenant IS NULL OR NOT (p_tenant IN (SELECT openexclusa.admin_tenants())) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
END
$$;

CREATE FUNCTION openexclusa.role_assignments_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'rolle.vergeben',
            jsonb_build_object('benutzer', NEW.user_id, 'rolle', NEW.role,
                               'selbst', NEW.user_id = openexclusa.current_user_id()));
        RETURN NEW;
    END IF;
    PERFORM openexclusa.audit_write(OLD.tenant_id, 'rolle.entzogen',
        jsonb_build_object('benutzer', OLD.user_id, 'rolle', OLD.role,
                           'selbst', OLD.user_id = openexclusa.current_user_id()));
    RETURN OLD;
END
$$;

CREATE FUNCTION openexclusa.session_create(p_user uuid, p_token_hash bytea, p_kind text, p_idle interval, p_lifetime interval) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    DELETE FROM openexclusa.sessions
     WHERE expires_at < now() OR last_seen + idle < now();
    INSERT INTO openexclusa.sessions (token_hash, user_id, kind, idle, expires_at)
    VALUES (p_token_hash, p_user, p_kind, p_idle, now() + p_lifetime);
$$;

CREATE FUNCTION openexclusa.session_delete(p_token_hash bytea) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    DELETE FROM openexclusa.sessions WHERE token_hash = p_token_hash
$$;

CREATE FUNCTION openexclusa.session_delete_user(p_user uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF p_user IS DISTINCT FROM openexclusa.current_user_id()
       AND NOT openexclusa.user_manageable(p_user) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    DELETE FROM openexclusa.sessions WHERE user_id = p_user;
END
$$;

CREATE FUNCTION openexclusa.session_factor_attempt(p_token_hash bytea) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v_n integer;
BEGIN
    UPDATE openexclusa.sessions SET factor_failures = factor_failures + 1
     WHERE token_hash = p_token_hash AND kind = 'zweiter_faktor' AND factor_failures < 5
    RETURNING factor_failures INTO v_n;
    IF NOT FOUND THEN
        DELETE FROM openexclusa.sessions WHERE token_hash = p_token_hash AND kind = 'zweiter_faktor';
        RETURN -1;
    END IF;
    RETURN 5 - v_n;
END
$$;

CREATE FUNCTION openexclusa.session_get(p_token_hash bytea) RETURNS TABLE(user_id uuid, kind text, totp_enabled boolean, locked_until timestamp with time zone)
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    UPDATE openexclusa.sessions s
       SET last_seen = now()
      FROM openexclusa.users u
     WHERE s.token_hash = p_token_hash
       AND u.id = s.user_id
       AND NOT u.disabled
       AND s.expires_at > now()
       AND s.last_seen + s.idle > now()
    RETURNING s.user_id, s.kind, u.totp_enabled, u.locked_until
$$;

CREATE FUNCTION openexclusa.session_max_for(p_user uuid) RETURNS interval
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT least(
        CASE WHEN u.platform_operator OR EXISTS (SELECT 1 FROM openexclusa.role_assignments r
                                                  WHERE r.user_id = u.id AND r.role = 'admin')
             THEN interval '12 hours' ELSE interval '7 days' END,
        (SELECT interval '1 hour' * d.session_hours FROM openexclusa.directories d WHERE d.id = u.directory_id))
      FROM openexclusa.users u WHERE u.id = p_user
$$;

CREATE FUNCTION openexclusa.settings_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NEW.mfa_policy IS DISTINCT FROM OLD.mfa_policy THEN
        PERFORM openexclusa.audit_write(NULL, 'einstellung.zweifaktor',
            jsonb_build_object('alt', OLD.mfa_policy, 'neu', NEW.mfa_policy));
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.settings_network_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NEW.outbound_networks IS DISTINCT FROM OLD.outbound_networks THEN
        PERFORM openexclusa.audit_write(NULL, 'einstellung.netzfreigabe',
            jsonb_build_object('alt', OLD.outbound_networks, 'neu', NEW.outbound_networks));
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.tenants_after_insert() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    INSERT INTO openexclusa.tenant_closure (ancestor, descendant, depth)
    SELECT NEW.id, NEW.id, 0
    UNION ALL
    SELECT c.ancestor, NEW.id, c.depth + 1
      FROM openexclusa.tenant_closure c
     WHERE c.descendant = NEW.parent_id;
    RETURN NULL;
END
$$;

CREATE FUNCTION openexclusa.tenants_before_update() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION 'Die ID eines Mandanten ist unveränderlich.';
    END IF;
    IF NEW.parent_id IS DISTINCT FROM OLD.parent_id THEN
        RAISE EXCEPTION 'Mandanten verschieben wird nicht unterstützt.';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.users_directory_guard() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF OLD.directory_id IS NOT NULL AND NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        RAISE EXCEPTION 'Das Passwort dieses Kontos verwaltet das Verzeichnis.' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.users_operator_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF NEW.platform_operator IS DISTINCT FROM OLD.platform_operator THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id,
            CASE WHEN NEW.platform_operator THEN 'betreiber.ernannt' ELSE 'betreiber.entzogen' END,
            jsonb_build_object('benutzer', NEW.id, 'email', NEW.email));
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION openexclusa.users_self_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.id = openexclusa.current_user_id()
       AND NOT (OLD.tenant_id IN (SELECT openexclusa.admin_tenants()))
       AND (NEW.display_name IS DISTINCT FROM OLD.display_name OR NEW.disabled IS DISTINCT FROM OLD.disabled) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF NEW.id = openexclusa.current_user_id() AND NEW.disabled AND NOT OLD.disabled THEN
        RAISE EXCEPTION 'Das eigene Konto kann nicht gesperrt werden.' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------
-- Trigger
-- ---------------------------------------------------------------------------

CREATE TRIGGER audit_before_insert BEFORE INSERT ON openexclusa.audit_log FOR EACH ROW EXECUTE FUNCTION openexclusa.audit_before_insert();

CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON openexclusa.audit_log FOR EACH STATEMENT EXECUTE FUNCTION openexclusa.audit_immutable();

CREATE TRIGGER audit_no_update BEFORE DELETE OR UPDATE ON openexclusa.audit_log FOR EACH ROW EXECUTE FUNCTION openexclusa.audit_immutable();

CREATE TRIGGER directories_audit_change AFTER INSERT OR UPDATE ON openexclusa.directories FOR EACH ROW EXECUTE FUNCTION openexclusa.directories_audit();

CREATE TRIGGER directories_audit_delete BEFORE DELETE ON openexclusa.directories FOR EACH ROW EXECUTE FUNCTION openexclusa.directories_audit();

CREATE TRIGGER directories_netbios_claim BEFORE INSERT OR UPDATE ON openexclusa.directories FOR EACH ROW EXECUTE FUNCTION openexclusa.directories_netbios_claim();

CREATE TRIGGER directory_domains_claim BEFORE INSERT ON openexclusa.directory_domains FOR EACH ROW EXECUTE FUNCTION openexclusa.directory_domains_claim();

CREATE TRIGGER directory_groups_audit AFTER INSERT OR DELETE ON openexclusa.directory_groups FOR EACH ROW EXECUTE FUNCTION openexclusa.directory_groups_audit();

CREATE TRIGGER directory_groups_check BEFORE INSERT OR UPDATE ON openexclusa.directory_groups FOR EACH ROW EXECUTE FUNCTION openexclusa.directory_groups_check();

CREATE TRIGGER labels_audit AFTER INSERT OR DELETE OR UPDATE ON openexclusa.labels FOR EACH ROW EXECUTE FUNCTION openexclusa.labels_audit();

CREATE TRIGGER role_assignments_audit AFTER INSERT OR DELETE ON openexclusa.role_assignments FOR EACH ROW EXECUTE FUNCTION openexclusa.role_assignments_audit();

CREATE TRIGGER role_assignments_directory BEFORE INSERT OR DELETE OR UPDATE ON openexclusa.role_assignments FOR EACH ROW EXECUTE FUNCTION openexclusa.directory_source_guard();

CREATE TRIGGER settings_audit BEFORE UPDATE ON openexclusa.settings FOR EACH ROW EXECUTE FUNCTION openexclusa.settings_audit();

CREATE TRIGGER settings_network_audit BEFORE UPDATE ON openexclusa.settings FOR EACH ROW EXECUTE FUNCTION openexclusa.settings_network_audit();

CREATE TRIGGER tenants_after_insert AFTER INSERT ON openexclusa.tenants FOR EACH ROW EXECUTE FUNCTION openexclusa.tenants_after_insert();

CREATE TRIGGER tenants_before_update BEFORE UPDATE ON openexclusa.tenants FOR EACH ROW EXECUTE FUNCTION openexclusa.tenants_before_update();

CREATE TRIGGER users_directory_guard BEFORE UPDATE ON openexclusa.users FOR EACH ROW EXECUTE FUNCTION openexclusa.users_directory_guard();

CREATE TRIGGER users_operator_audit AFTER UPDATE OF platform_operator ON openexclusa.users FOR EACH ROW EXECUTE FUNCTION openexclusa.users_operator_audit();

CREATE TRIGGER users_self_guard BEFORE UPDATE ON openexclusa.users FOR EACH ROW EXECUTE FUNCTION openexclusa.users_self_guard();

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------

ALTER TABLE openexclusa.audit_log ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.directories ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.directory_domains ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.directory_groups ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.labels ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.login_sources ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.recovery_codes ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.role_assignments ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.sessions ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.settings ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.tenants ENABLE ROW LEVEL SECURITY;

ALTER TABLE openexclusa.users ENABLE ROW LEVEL SECURITY;

CREATE POLICY audit_insert ON openexclusa.audit_log FOR INSERT TO openexclusa_app WITH CHECK (((openexclusa.current_user_id() IS NOT NULL) AND ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) OR ((tenant_id IS NULL) AND (openexclusa.is_root_admin() OR openexclusa.is_platform_operator())))));

CREATE POLICY audit_select ON openexclusa.audit_log FOR SELECT TO openexclusa_app USING (((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) OR ((tenant_id IS NULL) AND (openexclusa.is_root_admin() OR openexclusa.is_platform_operator()))));

CREATE POLICY directories_delete ON openexclusa.directories FOR DELETE TO openexclusa_app USING ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY directories_insert ON openexclusa.directories FOR INSERT TO openexclusa_app WITH CHECK ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY directories_select ON openexclusa.directories FOR SELECT TO openexclusa_app USING ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY directories_update ON openexclusa.directories FOR UPDATE TO openexclusa_app USING ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))) WITH CHECK ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY directory_domains_all ON openexclusa.directory_domains TO openexclusa_app USING ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))) WITH CHECK ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY directory_groups_all ON openexclusa.directory_groups TO openexclusa_app USING ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))) WITH CHECK (((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) AND (target_tenant IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))));

CREATE POLICY labels_select ON openexclusa.labels FOR SELECT TO openexclusa_app USING (((openexclusa.current_user_id() IS NOT NULL) AND ((tenant_id IS NULL) OR (tenant_id IN ( SELECT openexclusa.visible_tenants() AS visible_tenants)) OR (tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)))));

CREATE POLICY labels_write ON openexclusa.labels TO openexclusa_app USING ((((tenant_id IS NULL) AND openexclusa.is_platform_operator()) OR (tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)))) WITH CHECK ((((tenant_id IS NULL) AND openexclusa.is_platform_operator()) OR (tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))));

CREATE POLICY roles_delete ON openexclusa.role_assignments FOR DELETE TO openexclusa_app USING ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY roles_insert ON openexclusa.role_assignments FOR INSERT TO openexclusa_app WITH CHECK (((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) AND (user_id IN ( SELECT u.id
   FROM openexclusa.users u))));

CREATE POLICY roles_select ON openexclusa.role_assignments FOR SELECT TO openexclusa_app USING (((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) OR (user_id = openexclusa.current_user_id())));

CREATE POLICY settings_select ON openexclusa.settings FOR SELECT TO openexclusa_app USING ((openexclusa.current_user_id() IS NOT NULL));

CREATE POLICY settings_update ON openexclusa.settings FOR UPDATE TO openexclusa_app USING (openexclusa.is_platform_operator()) WITH CHECK (openexclusa.is_platform_operator());

CREATE POLICY tenants_delete ON openexclusa.tenants FOR DELETE TO openexclusa_app USING ((parent_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY tenants_insert ON openexclusa.tenants FOR INSERT TO openexclusa_app WITH CHECK (((parent_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) AND openexclusa.is_root_admin()));

CREATE POLICY tenants_select ON openexclusa.tenants FOR SELECT TO openexclusa_app USING ((id IN ( SELECT openexclusa.visible_tenants() AS visible_tenants)));

CREATE POLICY tenants_update ON openexclusa.tenants FOR UPDATE TO openexclusa_app USING ((id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))) WITH CHECK ((id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY users_delete ON openexclusa.users FOR DELETE TO openexclusa_app USING (((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) AND (id <> openexclusa.current_user_id()) AND openexclusa.user_manageable(id)));

CREATE POLICY users_insert ON openexclusa.users FOR INSERT TO openexclusa_app WITH CHECK ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)));

CREATE POLICY users_select ON openexclusa.users FOR SELECT TO openexclusa_app USING (((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) OR (id = openexclusa.current_user_id())));

CREATE POLICY users_update ON openexclusa.users FOR UPDATE TO openexclusa_app USING (((id = openexclusa.current_user_id()) OR ((tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants)) AND openexclusa.user_manageable(id)))) WITH CHECK (((id = openexclusa.current_user_id()) OR (tenant_id IN ( SELECT openexclusa.admin_tenants() AS admin_tenants))));

-- ---------------------------------------------------------------------------
-- Rechte der Anwendungs- und der Dienstrolle
-- ---------------------------------------------------------------------------

GRANT USAGE ON SCHEMA openexclusa TO openexclusa_app;
GRANT SELECT ON TABLE openexclusa.schema_migrations TO openexclusa_app;
GRANT USAGE ON SCHEMA openexclusa TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.admin_tenants() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.admin_tenants() TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.audit_auth(p_user uuid, p_action text, p_details jsonb) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.audit_auth(p_user uuid, p_action text, p_details jsonb) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.audit_before_insert() FROM PUBLIC;

GRANT SELECT ON TABLE openexclusa.audit_log TO openexclusa_app;

GRANT INSERT(tenant_id) ON TABLE openexclusa.audit_log TO openexclusa_app;

GRANT INSERT(action) ON TABLE openexclusa.audit_log TO openexclusa_app;

GRANT INSERT(details) ON TABLE openexclusa.audit_log TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.audit_entry_hash(e openexclusa.audit_log) FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.audit_immutable() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.audit_verify() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.audit_write(p_tenant uuid, p_action text, p_details jsonb) FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.auth_2fa_reset(p_email text) FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.auth_factor_gate(p_user uuid, p_source bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_factor_gate(p_user uuid, p_source bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_login_failed(p_user uuid, p_source bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_login_failed(p_user uuid, p_source bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_login_gate(p_user uuid, p_source bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_login_gate(p_user uuid, p_source bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_login_succeeded(p_user uuid, p_source bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_login_succeeded(p_user uuid, p_source bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_lookup(p_email text) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_lookup(p_email text) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_recovery_left(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_recovery_left(p_user uuid) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_recovery_set(p_user uuid, p_hashes bytea[]) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_recovery_set(p_user uuid, p_hashes bytea[]) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_recovery_use(p_user uuid, p_hash bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_recovery_use(p_user uuid, p_hash bytea) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_set_password(p_user uuid, p_hash text) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_set_password(p_user uuid, p_hash text) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_source_locked(p_user uuid, p_source bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_source_locked(p_user uuid, p_source bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_state(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_state(p_user uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.auth_totp_begin(p_user uuid, p_secret_enc bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_totp_begin(p_user uuid, p_secret_enc bytea) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_totp_enable(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_totp_enable(p_user uuid) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_totp_get(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_totp_get(p_user uuid) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_totp_use_step(p_user uuid, p_step bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.auth_totp_use_step(p_user uuid, p_step bigint) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.auth_unlock(p_email text) FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.current_user_id() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.current_user_id() TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.directories_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.directories_netbios_claim() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.directory_domain_list(p_directory uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_domain_list(p_directory uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_domains_claim() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.directory_for_login(p_domain text, p_netbios text) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_for_login(p_domain text, p_netbios text) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_group_names(p_directory uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_group_names(p_directory uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_groups_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.directory_groups_check() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.directory_oidc(p_directory uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_oidc(p_directory uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_secret(p_directory uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_secret(p_directory uuid) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.directory_source_guard() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.directory_sync_list() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_sync_list() TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_user_gone(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_user_gone(p_user uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_user_sync(p_directory uuid, p_external text, p_email text, p_name text, p_groups text[], p_active boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_user_sync(p_directory uuid, p_external text, p_email text, p_name text, p_groups text[], p_active boolean) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.directory_users(p_directory uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.directory_users(p_directory uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.effective_labels(p_tenant uuid, p_lang text) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.effective_labels(p_tenant uuid, p_lang text) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.is_platform_operator() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.is_platform_operator() TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.is_root_admin() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.is_root_admin() TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.labels_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.login_claim_decide(p_directory uuid, p_kind text, p_value text, p_approve boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.login_claim_decide(p_directory uuid, p_kind text, p_value text, p_approve boolean) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.login_claims() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.login_claims() TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.mfa_required_for(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.mfa_required_for(p_user uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.my_tenant_roles() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.my_tenant_roles() TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.outbound_networks() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.outbound_networks() TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.require_admin(p_tenant uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.require_self(p_user uuid) FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.role_assignments_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.session_create(p_user uuid, p_token_hash bytea, p_kind text, p_idle interval, p_lifetime interval) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.session_create(p_user uuid, p_token_hash bytea, p_kind text, p_idle interval, p_lifetime interval) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.session_delete(p_token_hash bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.session_delete(p_token_hash bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.session_delete_user(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.session_delete_user(p_user uuid) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.session_factor_attempt(p_token_hash bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.session_factor_attempt(p_token_hash bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.session_get(p_token_hash bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.session_get(p_token_hash bytea) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.session_max_for(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.session_max_for(p_user uuid) TO openexclusa_dienst;

REVOKE ALL ON FUNCTION openexclusa.settings_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.settings_network_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.tenants_after_insert() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.tenants_before_update() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.tenants_with_role(roles text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.tenants_with_role(roles text[]) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.user_manageable(p_user uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.user_manageable(p_user uuid) TO openexclusa_app;

REVOKE ALL ON FUNCTION openexclusa.users_directory_guard() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.users_operator_audit() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.users_self_guard() FROM PUBLIC;

REVOKE ALL ON FUNCTION openexclusa.visible_tenants() FROM PUBLIC;
GRANT ALL ON FUNCTION openexclusa.visible_tenants() TO openexclusa_app;

GRANT DELETE ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(id),INSERT(id) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(tenant_id),INSERT(tenant_id) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(kind),INSERT(kind) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(name),INSERT(name),UPDATE(name) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(url),INSERT(url),UPDATE(url) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(ca_pem),INSERT(ca_pem),UPDATE(ca_pem) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(bind_dn),INSERT(bind_dn),UPDATE(bind_dn) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT INSERT(bind_pass_enc),UPDATE(bind_pass_enc) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(base_dn),INSERT(base_dn),UPDATE(base_dn) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(netbios),INSERT(netbios),UPDATE(netbios) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(netbios_status) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(nested_groups),INSERT(nested_groups),UPDATE(nested_groups) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(email_claim),INSERT(email_claim),UPDATE(email_claim) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(mfa_required),INSERT(mfa_required),UPDATE(mfa_required) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(session_hours),INSERT(session_hours),UPDATE(session_hours) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(enabled),UPDATE(enabled) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(created_at) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT(updated_at),UPDATE(updated_at) ON TABLE openexclusa.directories TO openexclusa_app;

GRANT SELECT,DELETE ON TABLE openexclusa.directory_domains TO openexclusa_app;

GRANT INSERT(domain) ON TABLE openexclusa.directory_domains TO openexclusa_app;

GRANT INSERT(directory_id) ON TABLE openexclusa.directory_domains TO openexclusa_app;

GRANT INSERT(tenant_id) ON TABLE openexclusa.directory_domains TO openexclusa_app;

GRANT SELECT,INSERT,DELETE ON TABLE openexclusa.directory_groups TO openexclusa_app;

GRANT SELECT,DELETE ON TABLE openexclusa.labels TO openexclusa_app;

GRANT INSERT(tenant_id) ON TABLE openexclusa.labels TO openexclusa_app;

GRANT INSERT(key) ON TABLE openexclusa.labels TO openexclusa_app;

GRANT INSERT(lang) ON TABLE openexclusa.labels TO openexclusa_app;

GRANT INSERT(one),UPDATE(one) ON TABLE openexclusa.labels TO openexclusa_app;

GRANT INSERT(many),UPDATE(many) ON TABLE openexclusa.labels TO openexclusa_app;

GRANT UPDATE(updated_at) ON TABLE openexclusa.labels TO openexclusa_app;

GRANT SELECT,DELETE ON TABLE openexclusa.role_assignments TO openexclusa_app;

GRANT INSERT(user_id) ON TABLE openexclusa.role_assignments TO openexclusa_app;

GRANT INSERT(tenant_id) ON TABLE openexclusa.role_assignments TO openexclusa_app;

GRANT INSERT(role) ON TABLE openexclusa.role_assignments TO openexclusa_app;

GRANT SELECT(source) ON TABLE openexclusa.role_assignments TO openexclusa_app;

GRANT SELECT ON TABLE openexclusa.settings TO openexclusa_app;

GRANT UPDATE(mfa_policy) ON TABLE openexclusa.settings TO openexclusa_app;




GRANT UPDATE(outbound_networks) ON TABLE openexclusa.settings TO openexclusa_app;

GRANT SELECT,DELETE ON TABLE openexclusa.tenants TO openexclusa_app;

GRANT INSERT(parent_id) ON TABLE openexclusa.tenants TO openexclusa_app;

GRANT INSERT(name),UPDATE(name) ON TABLE openexclusa.tenants TO openexclusa_app;

GRANT DELETE ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(id) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(tenant_id),INSERT(tenant_id) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(email),INSERT(email) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(display_name),INSERT(display_name),UPDATE(display_name) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(language),INSERT(language),UPDATE(language) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(auth_source) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(disabled),UPDATE(disabled) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(platform_operator) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(totp_enabled) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(last_login_at) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(created_at) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(directory_id) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(synced_at) ON TABLE openexclusa.users TO openexclusa_app;

GRANT SELECT(directory_disabled) ON TABLE openexclusa.users TO openexclusa_app;
