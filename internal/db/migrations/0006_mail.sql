-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Mail über SMTP: Einstellungen der Installation (nur Betreiber), Postausgang
-- mit Wiederholungen, Einstellungen und Vorlagen je Mandant. Gesendet wird im
-- Hintergrund über die Dienst-Rolle; die Anwendung reiht nichts selbst ein.
-- Ein Kennwort steht nie in einer Mail; nach dem Senden wird der Text geleert
-- (datensparsam), der Eintrag bleibt 30 Tage als Nachweis.

CREATE TABLE openexclusa.mail_settings (
    id boolean DEFAULT true NOT NULL PRIMARY KEY,
    host text DEFAULT '' NOT NULL,
    port integer DEFAULT 587 NOT NULL,
    security text DEFAULT 'starttls' NOT NULL,
    username text DEFAULT '' NOT NULL,
    password_enc bytea,
    sender text DEFAULT '' NOT NULL,
    sender_name text DEFAULT '' NOT NULL,
    ca_pem text DEFAULT '' NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT mail_settings_id_check CHECK (id),
    CONSTRAINT mail_settings_host_check CHECK (char_length(host) <= 253 AND host !~ '[[:space:][:cntrl:]/@]'),
    CONSTRAINT mail_settings_port_check CHECK (port BETWEEN 1 AND 65535),
    CONSTRAINT mail_settings_security_check CHECK (security IN ('tls', 'starttls')),
    CONSTRAINT mail_settings_username_check CHECK (char_length(username) <= 254 AND username !~ '[[:cntrl:]]'),
    CONSTRAINT mail_settings_sender_check CHECK (char_length(sender) <= 254 AND sender !~ '[[:space:][:cntrl:]<>]'),
    CONSTRAINT mail_settings_sender_name_check CHECK (char_length(sender_name) <= 100 AND sender_name !~ '[[:cntrl:]]'),
    CONSTRAINT mail_settings_ca_check CHECK (octet_length(ca_pem) <= 65536)
);
INSERT INTO openexclusa.mail_settings DEFAULT VALUES;

ALTER TABLE openexclusa.mail_settings ENABLE ROW LEVEL SECURITY;
CREATE POLICY mail_settings_select ON openexclusa.mail_settings FOR SELECT TO openexclusa_app
    USING (openexclusa.is_platform_operator());
CREATE POLICY mail_settings_update ON openexclusa.mail_settings FOR UPDATE TO openexclusa_app
    USING (openexclusa.is_platform_operator()) WITH CHECK (openexclusa.is_platform_operator());
GRANT SELECT (id, host, port, security, username, sender, sender_name, ca_pem, updated_at) ON openexclusa.mail_settings TO openexclusa_app;
GRANT UPDATE (host, port, security, username, password_enc, sender, sender_name, ca_pem) ON openexclusa.mail_settings TO openexclusa_app;

CREATE FUNCTION openexclusa.mail_password_set() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT openexclusa.is_platform_operator() AND password_enc IS NOT NULL FROM openexclusa.mail_settings
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_password_set() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_password_set() TO openexclusa_app;

-- Ob der Versand eingerichtet ist (für Hinweise in der Oberfläche jedes
-- Mandanten, ohne die Einstellungen selbst zu zeigen).
CREATE FUNCTION openexclusa.mail_configured() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT host <> '' AND sender <> '' FROM openexclusa.mail_settings
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_configured() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_configured() TO openexclusa_app;

CREATE FUNCTION openexclusa.mail_settings_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    NEW.updated_at := now();
    PERFORM openexclusa.audit_write(NULL, 'mail.einstellungen',
        jsonb_build_object('server', NEW.host, 'port', NEW.port, 'sicherheit', NEW.security, 'absender', NEW.sender,
                           'kennwort_geaendert', NEW.password_enc IS DISTINCT FROM OLD.password_enc,
                           'ca_geaendert', NEW.ca_pem IS DISTINCT FROM OLD.ca_pem));
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_settings_audit() FROM PUBLIC;
CREATE TRIGGER mail_settings_audit BEFORE UPDATE ON openexclusa.mail_settings
    FOR EACH ROW EXECUTE FUNCTION openexclusa.mail_settings_audit();

-- Für den Versand (Dienst-Rolle): mit verschlüsseltem Kennwort.
CREATE FUNCTION openexclusa.mail_settings_for_send() RETURNS TABLE(host text, port integer, security text, username text,
        password_enc bytea, sender text, sender_name text, ca_pem text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT host, port, security, username, password_enc, sender, sender_name, ca_pem FROM openexclusa.mail_settings
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_settings_for_send() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_settings_for_send() TO openexclusa_dienst;

-- Einstellungen je Mandant: Sammelpostfach für neue Anträge (sonst jede
-- Person mit Rolle Admin oder Verwalter einzeln) und welche Mails gehen.
CREATE TABLE openexclusa.tenant_mail (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    request_inbox text DEFAULT '' NOT NULL,
    on_request boolean DEFAULT true NOT NULL,
    on_decision boolean DEFAULT true NOT NULL,
    on_access boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT tenant_mail_inbox_check CHECK (char_length(request_inbox) <= 254 AND request_inbox !~ '[[:space:][:cntrl:]<>,;]')
);
ALTER TABLE openexclusa.tenant_mail ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_mail_select ON openexclusa.tenant_mail FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY tenant_mail_insert ON openexclusa.tenant_mail FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY tenant_mail_update ON openexclusa.tenant_mail FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT (tenant_id, request_inbox, on_request, on_decision, on_access),
    UPDATE (request_inbox, on_request, on_decision, on_access) ON openexclusa.tenant_mail TO openexclusa_app;

-- Eigene Vorlagen je Mandant und Sprache; ohne Eintrag gilt die des
-- nächsthöheren Mandanten, sonst die eingebaute.
CREATE TABLE openexclusa.mail_templates (
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    kind text NOT NULL,
    lang text NOT NULL,
    subject text NOT NULL,
    body text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    PRIMARY KEY (tenant_id, kind, lang),
    CONSTRAINT mail_templates_kind_check CHECK (kind IN ('antrag.neu', 'antrag.erledigt', 'antrag.abgelehnt', 'konto.zugang')),
    CONSTRAINT mail_templates_lang_check CHECK (lang IN ('de', 'en')),
    CONSTRAINT mail_templates_subject_check CHECK (char_length(subject) BETWEEN 1 AND 200 AND subject !~ '[[:cntrl:]]'),
    CONSTRAINT mail_templates_body_check CHECK (char_length(body) BETWEEN 1 AND 8000)
);
ALTER TABLE openexclusa.mail_templates ENABLE ROW LEVEL SECURITY;
CREATE POLICY mail_templates_select ON openexclusa.mail_templates FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY mail_templates_write ON openexclusa.mail_templates FOR ALL TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, UPDATE, DELETE ON openexclusa.mail_templates TO openexclusa_app;

CREATE FUNCTION openexclusa.mail_tenant_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_TABLE_NAME = 'tenant_mail' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'mail.mandant',
            jsonb_build_object('postfach', NEW.request_inbox, 'antrag', NEW.on_request, 'entscheidung', NEW.on_decision,
                               'zugang', NEW.on_access));
        NEW.updated_at := now();
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        PERFORM openexclusa.audit_write(OLD.tenant_id, 'mail.vorlage.zurueckgesetzt',
            jsonb_build_object('art', OLD.kind, 'sprache', OLD.lang));
        RETURN OLD;
    END IF;
    PERFORM openexclusa.audit_write(NEW.tenant_id, 'mail.vorlage.geaendert',
        jsonb_build_object('art', NEW.kind, 'sprache', NEW.lang, 'betreff', NEW.subject));
    NEW.updated_at := now();
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_tenant_audit() FROM PUBLIC;
CREATE TRIGGER tenant_mail_audit BEFORE INSERT OR UPDATE ON openexclusa.tenant_mail
    FOR EACH ROW EXECUTE FUNCTION openexclusa.mail_tenant_audit();
CREATE TRIGGER mail_templates_audit BEFORE INSERT OR UPDATE OR DELETE ON openexclusa.mail_templates
    FOR EACH ROW EXECUTE FUNCTION openexclusa.mail_tenant_audit();

-- Postausgang.
CREATE TABLE openexclusa.mail_outbox (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    kind text NOT NULL,
    recipient text NOT NULL,
    subject text NOT NULL,
    body text NOT NULL,
    brand_name text DEFAULT '' NOT NULL,
    button text DEFAULT '' NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone,
    status text DEFAULT 'wartet' NOT NULL,
    last_error text DEFAULT '' NOT NULL,
    CONSTRAINT mail_outbox_kind_check CHECK (kind IN ('test', 'antrag.neu', 'antrag.erledigt', 'antrag.abgelehnt', 'konto.zugang', 'auftrag')),
    CONSTRAINT mail_outbox_recipient_check CHECK (char_length(recipient) BETWEEN 3 AND 254 AND recipient !~ '[[:space:][:cntrl:]<>,;]'),
    CONSTRAINT mail_outbox_subject_check CHECK (char_length(subject) <= 200 AND subject !~ '[[:cntrl:]]'),
    CONSTRAINT mail_outbox_body_check CHECK (octet_length(body) <= 16384),
    CONSTRAINT mail_outbox_brand_check CHECK (char_length(brand_name) <= 100 AND brand_name !~ '[[:cntrl:]]' AND button ~ '^(#[0-9a-f]{6})?$'),
    CONSTRAINT mail_outbox_status_check CHECK (status IN ('wartet', 'gesendet', 'aufgegeben')),
    CONSTRAINT mail_outbox_error_check CHECK (char_length(last_error) <= 500)
);
CREATE INDEX mail_outbox_due ON openexclusa.mail_outbox (next_at) WHERE status = 'wartet';
CREATE INDEX mail_outbox_tenant ON openexclusa.mail_outbox (tenant_id, created_at);

ALTER TABLE openexclusa.mail_outbox ENABLE ROW LEVEL SECURITY;
CREATE POLICY mail_outbox_select ON openexclusa.mail_outbox FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()) OR (tenant_id IS NULL AND openexclusa.is_platform_operator()));
GRANT SELECT (id, tenant_id, kind, recipient, subject, created_at, attempts, next_at, sent_at, status, last_error)
    ON openexclusa.mail_outbox TO openexclusa_app;

CREATE FUNCTION openexclusa.mail_queue(p_tenant uuid, p_kind text, p_to text, p_subject text, p_body text, p_brand text, p_button text) RETURNS uuid
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    INSERT INTO openexclusa.mail_outbox (tenant_id, kind, recipient, subject, body, brand_name, button)
    VALUES (p_tenant, p_kind, p_to, p_subject, p_body, p_brand, p_button) RETURNING id
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_queue(uuid, text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_queue(uuid, text, text, text, text, text, text) TO openexclusa_dienst;

-- Fällige Mails holen und reservieren (mehrere Server senden nichts
-- doppelt). Die Reservierung (15 Minuten) ist länger als ein Durchgang des
-- Servers dauern kann: höchstens 10 Mails mit je höchstens 30 Sekunden.
CREATE FUNCTION openexclusa.mail_due(p_limit integer) RETURNS TABLE(id uuid, kind text, recipient text, subject text, body text, brand_name text,
        button text, attempts integer)
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    UPDATE openexclusa.mail_outbox o SET next_at = now() + interval '15 minutes'
     WHERE o.id IN (SELECT x.id FROM openexclusa.mail_outbox x WHERE x.status = 'wartet' AND x.next_at <= now()
                     ORDER BY x.next_at LIMIT least(greatest(p_limit, 1), 50) FOR UPDATE SKIP LOCKED)
    RETURNING o.id, o.kind, o.recipient, o.subject, o.body, o.brand_name, o.button, o.attempts
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_due(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_due(integer) TO openexclusa_dienst;

-- Ergebnis eintragen: gesendet (Text leeren) oder Fehler mit Wartezeit, die
-- sich verdoppelt (1, 2, 4 … Minuten); nach 8 Versuchen aufgegeben.
CREATE FUNCTION openexclusa.mail_result(p_id uuid, p_ok boolean, p_error text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    o openexclusa.mail_outbox;
BEGIN
    SELECT * INTO o FROM openexclusa.mail_outbox WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF p_ok THEN
        UPDATE openexclusa.mail_outbox SET status = 'gesendet', sent_at = now(), body = '', attempts = o.attempts + 1, last_error = ''
         WHERE id = p_id;
        RETURN;
    END IF;
    UPDATE openexclusa.mail_outbox
       SET attempts = o.attempts + 1, last_error = left(coalesce(p_error, ''), 500),
           next_at = now() + make_interval(mins => (2 ^ least(o.attempts, 10))::int),
           status = CASE WHEN o.attempts + 1 >= 8 THEN 'aufgegeben' ELSE 'wartet' END,
           body = CASE WHEN o.attempts + 1 >= 8 THEN '' ELSE o.body END
     WHERE id = p_id;
    IF o.attempts + 1 >= 8 THEN
        PERFORM openexclusa.audit_write(o.tenant_id, 'mail.aufgegeben',
            jsonb_build_object('art', o.kind, 'an', o.recipient, 'fehler', left(coalesce(p_error, ''), 200)));
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_result(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_result(uuid, boolean, text) TO openexclusa_dienst;

-- Aufräumen: gesendete und aufgegebene Einträge nach 30 Tagen.
CREATE FUNCTION openexclusa.mail_cleanup() RETURNS integer
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    WITH d AS (DELETE FROM openexclusa.mail_outbox WHERE status <> 'wartet' AND created_at < now() - interval '30 days' RETURNING 1)
    SELECT count(*)::int FROM d
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_cleanup() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_cleanup() TO openexclusa_dienst;

-- Wohin und in welcher Sprache: Einstellungen und Vorlage des Mandanten
-- (nächster Vorfahr mit eigener Vorlage), Empfänger neuer Anträge.
CREATE FUNCTION openexclusa.mail_tenant_settings(p_tenant uuid) RETURNS TABLE(request_inbox text, on_request boolean, on_decision boolean,
        on_access boolean, tenant_name text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT coalesce(m.request_inbox, ''), coalesce(m.on_request, true), coalesce(m.on_decision, true), coalesce(m.on_access, true), t.name
      FROM openexclusa.tenants t LEFT JOIN openexclusa.tenant_mail m ON m.tenant_id = t.id
     WHERE t.id = p_tenant
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_tenant_settings(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_tenant_settings(uuid) TO openexclusa_dienst;

CREATE FUNCTION openexclusa.mail_template_for(p_tenant uuid, p_kind text, p_lang text) RETURNS TABLE(subject text, body text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT m.subject, m.body FROM openexclusa.mail_templates m
      JOIN openexclusa.tenant_closure c ON c.ancestor = m.tenant_id AND c.descendant = p_tenant
     WHERE m.kind = p_kind AND m.lang = p_lang
     ORDER BY c.depth LIMIT 1
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_template_for(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_template_for(uuid, text, text) TO openexclusa_dienst;

CREATE FUNCTION openexclusa.mail_request_recipients(p_tenant uuid) RETURNS TABLE(email text, lang text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT u.email, u.language
      FROM openexclusa.role_assignments r
      JOIN openexclusa.users u ON u.id = r.user_id AND NOT u.disabled
      JOIN openexclusa.tenant_closure c ON c.ancestor = r.tenant_id AND c.descendant = p_tenant
     WHERE r.role IN ('admin', 'verwalter') AND u.email LIKE '%_@_%'
     ORDER BY u.email LIMIT 20
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_request_recipients(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_request_recipients(uuid) TO openexclusa_dienst;

CREATE FUNCTION openexclusa.mail_user(p_user uuid) RETURNS TABLE(email text, lang text, name text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT email, language, display_name FROM openexclusa.users WHERE id = p_user AND NOT disabled
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_user(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_user(uuid) TO openexclusa_dienst;

-- Wirksame Vorlagen für die Einstellungsseite (eigene oder vom nächsten
-- Vorfahren), nur für Admins und Verwalter des Mandanten.
CREATE FUNCTION openexclusa.mail_templates_effective(p_tenant uuid) RETURNS TABLE(kind text, lang text, subject text, body text, owner uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT ON (m.kind, m.lang) m.kind, m.lang, m.subject, m.body, m.tenant_id
      FROM openexclusa.mail_templates m
      JOIN openexclusa.tenant_closure c ON c.ancestor = m.tenant_id AND c.descendant = p_tenant
     WHERE p_tenant IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
     ORDER BY m.kind, m.lang, c.depth
$$;
REVOKE ALL ON FUNCTION openexclusa.mail_templates_effective(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.mail_templates_effective(uuid) TO openexclusa_app;
