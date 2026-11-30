-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Vorlagen je OU für neue Konten: Gruppen und Vorgaben, die beim Anlegen in
-- dieser OU (und darunter, wenn dort keine eigene Vorlage liegt) vorbelegt
-- werden. Gebunden an die objectGUID der OU wie die Freigaben. Pflegen nur
-- Admins; lesen alle mit Rolle im Mandanten.

CREATE TABLE openexclusa.ad_vorlagen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    ou_guid bytea NOT NULL,
    dn text NOT NULL,
    gruppen bytea[] DEFAULT '{}' NOT NULL,
    abteilung text DEFAULT '' NOT NULL,
    titel text DEFAULT '' NOT NULL,
    upn_suffix text DEFAULT '' NOT NULL,
    beschreibung text DEFAULT '' NOT NULL,
    wechseln boolean DEFAULT true NOT NULL,
    aktiv boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_vorlagen_guid_check CHECK (octet_length(ou_guid) = 16),
    CONSTRAINT ad_vorlagen_dn_check CHECK (char_length(dn) BETWEEN 3 AND 1000 AND dn !~ '[[:cntrl:]]'),
    CONSTRAINT ad_vorlagen_gruppen_check CHECK (cardinality(gruppen) <= 50),
    CONSTRAINT ad_vorlagen_text_check CHECK (char_length(abteilung) <= 128 AND char_length(titel) <= 128
        AND char_length(upn_suffix) <= 200 AND char_length(beschreibung) <= 256
        AND (abteilung || titel || upn_suffix || beschreibung) !~ '[[:cntrl:]]'),
    CONSTRAINT ad_vorlagen_einmal UNIQUE (directory_id, ou_guid)
);
CREATE INDEX ad_vorlagen_tenant ON openexclusa.ad_vorlagen (tenant_id);

ALTER TABLE openexclusa.ad_vorlagen ENABLE ROW LEVEL SECURITY;
ALTER TABLE openexclusa.ad_vorlagen FORCE ROW LEVEL SECURITY;
CREATE POLICY ad_vorlagen_select ON openexclusa.ad_vorlagen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.visible_tenants()));
CREATE POLICY ad_vorlagen_insert ON openexclusa.ad_vorlagen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND directory_id IN (SELECT d.id FROM openexclusa.directories d WHERE d.tenant_id = ad_vorlagen.tenant_id AND d.ad_verwaltung));
CREATE POLICY ad_vorlagen_update ON openexclusa.ad_vorlagen FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()))
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_vorlagen_delete ON openexclusa.ad_vorlagen FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, DELETE ON openexclusa.ad_vorlagen TO openexclusa_app;
GRANT UPDATE (dn, gruppen, abteilung, titel, upn_suffix, beschreibung, wechseln, aktiv, updated_at) ON openexclusa.ad_vorlagen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_vorlagen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.vorlage.entfernt', jsonb_build_object('vorlage', OLD.id, 'ou', OLD.dn));
        RETURN OLD;
    END IF;
    PERFORM openexclusa.audit_write(NEW.tenant_id, CASE TG_OP WHEN 'INSERT' THEN 'ad.vorlage.angelegt' ELSE 'ad.vorlage.geaendert' END,
        jsonb_build_object('vorlage', NEW.id, 'ou', NEW.dn, 'gruppen', cardinality(NEW.gruppen), 'abteilung', NEW.abteilung,
                           'titel', NEW.titel, 'aktiv', NEW.aktiv, 'wechseln', NEW.wechseln));
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_vorlagen_audit() FROM PUBLIC;
CREATE TRIGGER ad_vorlagen_audit_change AFTER INSERT OR UPDATE ON openexclusa.ad_vorlagen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_vorlagen_audit();
CREATE TRIGGER ad_vorlagen_audit_delete BEFORE DELETE ON openexclusa.ad_vorlagen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_vorlagen_audit();
