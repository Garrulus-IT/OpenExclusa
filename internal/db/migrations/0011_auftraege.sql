-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Dienstleister-Aufträge und Funktionspostfächer ohne Zugriff auf Exchange:
-- Ein Auftrag ist eine Mail an einen Dienstleister (z. B. „Postfach
-- anlegen“) mit Abhak-Schritt in OpenExclusa. Ein Funktionspostfach ist ein
-- Eintrag mit der AD-Gruppe, über die der Betreiber den Zugriff steuert;
-- Zugriff geben heißt: Mitglied dieser Gruppe werden.

CREATE TABLE openexclusa.ad_dienstleister (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    name text NOT NULL,
    mail text NOT NULL,
    bei_eintritt text DEFAULT '' NOT NULL,
    bei_austritt text DEFAULT '' NOT NULL,
    bei_wechsel text DEFAULT '' NOT NULL,
    aktiv boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_dienstleister_name_check CHECK (char_length(name) BETWEEN 1 AND 100 AND name !~ '[[:cntrl:]]'),
    CONSTRAINT ad_dienstleister_mail_check CHECK (char_length(mail) BETWEEN 3 AND 254 AND mail !~ '[[:space:][:cntrl:]<>,;]'),
    CONSTRAINT ad_dienstleister_text_check CHECK (char_length(bei_eintritt) <= 1000 AND char_length(bei_austritt) <= 1000
        AND char_length(bei_wechsel) <= 1000)
);
CREATE INDEX ad_dienstleister_tenant ON openexclusa.ad_dienstleister (tenant_id);
ALTER TABLE openexclusa.ad_dienstleister ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_dienstleister_select ON openexclusa.ad_dienstleister FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY ad_dienstleister_write ON openexclusa.ad_dienstleister FOR ALL TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_dienstleister TO openexclusa_app;
GRANT UPDATE (name, mail, bei_eintritt, bei_austritt, bei_wechsel, aktiv, updated_at) ON openexclusa.ad_dienstleister TO openexclusa_app;

CREATE TABLE openexclusa.ad_auftraege (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    nummer bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    dienstleister_id uuid REFERENCES openexclusa.ad_dienstleister (id) ON DELETE SET NULL,
    dienstleister text NOT NULL,
    anlass text NOT NULL,
    konto_id text DEFAULT '' NOT NULL,
    konto_name text DEFAULT '' NOT NULL,
    text text NOT NULL,
    status text DEFAULT 'offen' NOT NULL,
    erstellt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    erledigt_von uuid REFERENCES openexclusa.users (id),
    erledigt_am timestamp with time zone,
    notiz text DEFAULT '' NOT NULL,
    CONSTRAINT ad_auftraege_anlass_check CHECK (anlass IN ('eintritt', 'austritt', 'wechsel', 'manuell')),
    CONSTRAINT ad_auftraege_status_check CHECK (status IN ('offen', 'erledigt')),
    CONSTRAINT ad_auftraege_text_check CHECK (char_length(text) BETWEEN 1 AND 2000 AND char_length(notiz) <= 500
        AND char_length(dienstleister) <= 100 AND char_length(konto_name) <= 300 AND konto_id ~ '^([0-9a-f-]{36})?$')
);
CREATE INDEX ad_auftraege_offen ON openexclusa.ad_auftraege (tenant_id, status, erstellt_am);
ALTER TABLE openexclusa.ad_auftraege ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_auftraege_select ON openexclusa.ad_auftraege FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
CREATE POLICY ad_auftraege_insert ON openexclusa.ad_auftraege FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
                AND erstellt_von = openexclusa.current_user_id() AND status = 'offen' AND erledigt_von IS NULL);
GRANT SELECT ON openexclusa.ad_auftraege TO openexclusa_app;
GRANT INSERT (tenant_id, dienstleister_id, dienstleister, anlass, konto_id, konto_name, text, erstellt_von) ON openexclusa.ad_auftraege TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_auftraege_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_TABLE_NAME = 'ad_dienstleister' THEN
        IF TG_OP = 'DELETE' THEN
            PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.dienstleister.entfernt', jsonb_build_object('name', OLD.name));
            RETURN OLD;
        END IF;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.dienstleister.' || CASE TG_OP WHEN 'INSERT' THEN 'angelegt' ELSE 'geaendert' END,
            jsonb_build_object('name', NEW.name, 'mail', NEW.mail));
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME = 'ad_postfaecher' THEN
        IF TG_OP = 'DELETE' THEN
            PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.postfach.entfernt', jsonb_build_object('name', OLD.name, 'adresse', OLD.adresse));
            RETURN OLD;
        END IF;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.postfach.angelegt', jsonb_build_object('name', NEW.name, 'adresse', NEW.adresse));
        RETURN NEW;
    END IF;
    IF TG_OP = 'INSERT' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.auftrag.erstellt',
            jsonb_build_object('auftrag', NEW.id, 'nummer', NEW.nummer, 'dienstleister', NEW.dienstleister, 'anlass', NEW.anlass,
                               'id', NEW.konto_id, 'konto', NEW.konto_name));
    ELSIF NEW.status = 'erledigt' AND OLD.status <> 'erledigt' THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.auftrag.erledigt',
            jsonb_build_object('auftrag', NEW.id, 'nummer', NEW.nummer, 'dienstleister', NEW.dienstleister, 'notiz', NEW.notiz));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_auftraege_audit() FROM PUBLIC;
CREATE TRIGGER ad_auftraege_audit AFTER INSERT OR UPDATE ON openexclusa.ad_auftraege
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_auftraege_audit();
CREATE TRIGGER ad_dienstleister_audit_change AFTER INSERT OR UPDATE ON openexclusa.ad_dienstleister
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_auftraege_audit();
CREATE TRIGGER ad_dienstleister_audit_delete BEFORE DELETE ON openexclusa.ad_dienstleister
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_auftraege_audit();

CREATE FUNCTION openexclusa.ad_auftrag_erledigen(p_id uuid, p_notiz text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    t uuid;
BEGIN
    SELECT tenant_id INTO t FROM openexclusa.ad_auftraege WHERE id = p_id AND status = 'offen' FOR UPDATE;
    IF t IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF coalesce(openexclusa.ad_rolle(t), '') NOT IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    UPDATE openexclusa.ad_auftraege SET status = 'erledigt', erledigt_von = openexclusa.current_user_id(), erledigt_am = now(),
           notiz = left(coalesce(p_notiz, ''), 500) WHERE id = p_id;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_auftrag_erledigen(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_auftrag_erledigen(uuid, text) TO openexclusa_app;

CREATE TABLE openexclusa.ad_postfaecher (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    name text NOT NULL,
    adresse text NOT NULL,
    gruppe_guid bytea NOT NULL,
    gruppe_dn text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_postfaecher_name_check CHECK (char_length(name) BETWEEN 1 AND 100 AND name !~ '[[:cntrl:]]'),
    CONSTRAINT ad_postfaecher_adresse_check CHECK (char_length(adresse) BETWEEN 3 AND 254 AND adresse !~ '[[:space:][:cntrl:]<>,;]'),
    CONSTRAINT ad_postfaecher_guid_check CHECK (octet_length(gruppe_guid) = 16 AND char_length(gruppe_dn) <= 1000),
    CONSTRAINT ad_postfaecher_einmal UNIQUE (tenant_id, adresse)
);
ALTER TABLE openexclusa.ad_postfaecher ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_postfaecher_select ON openexclusa.ad_postfaecher FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser'])));
CREATE POLICY ad_postfaecher_write ON openexclusa.ad_postfaecher FOR ALL TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_postfaecher TO openexclusa_app;
CREATE TRIGGER ad_postfaecher_audit_change AFTER INSERT ON openexclusa.ad_postfaecher
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_auftraege_audit();
CREATE TRIGGER ad_postfaecher_audit_delete BEFORE DELETE ON openexclusa.ad_postfaecher
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_auftraege_audit();
