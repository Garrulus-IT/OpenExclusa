-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Helpdesk (0.13.0), Block A: eigene Rollen mit ausgewählten Rechten,
-- Einstellungen zum Anlegen von Gruppen. Ergänzt nur; die festen Rollen
-- verhalten sich wie vorher.

-- ---------------------------------------------------------------------------
-- Eigene Rollen: Eine Person mit der festen Rolle „Leser“ bekommt darüber
-- einzelne Aktionen der Kontenverwaltung dazu (etwa nur entsperren und
-- Kennwort setzen), wahlweise nur in einem Teil der freigegebenen OUs. Eine
-- eigene Rolle kann nie mehr als ein Verwalter: Sie kennt nur die Aktionen
-- der Liste, und alles andere (Anträge, Mitteilungen, Einstellungen) bleibt,
-- wie es für Leser ist. Anlegen, Wechsel und Austritt bleiben Verwaltern
-- vorbehalten: An ihnen hängen Anträge, geplante Vorgänge und Protokolle. Wer schon Verwalter oder Admin ist, für den ändert
-- eine eigene Rolle nichts. Sie gilt genau in ihrem Mandanten.
CREATE TABLE openexclusa.ad_eigene_rollen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    name text NOT NULL,
    beschreibung text DEFAULT '' NOT NULL,
    aktionen text[] NOT NULL,
    ous bytea[] DEFAULT '{}' NOT NULL,
    erstellt_von uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_eigene_rollen_name_check CHECK (char_length(name) BETWEEN 1 AND 64 AND name !~ '[[:cntrl:]]' AND name = btrim(name)),
    CONSTRAINT ad_eigene_rollen_text_check CHECK (char_length(beschreibung) <= 300 AND beschreibung !~ '[[:cntrl:]]'),
    CONSTRAINT ad_eigene_rollen_aktionen_check CHECK (cardinality(aktionen) BETWEEN 1 AND 20
        AND aktionen <@ ARRAY['entsperren', 'kennwort', 'deaktivieren', 'aktivieren', 'angaben', 'ablauf', 'gruppe']),
    CONSTRAINT ad_eigene_rollen_ous_check CHECK (cardinality(ous) <= 50)
);
CREATE UNIQUE INDEX ad_eigene_rollen_einmal ON openexclusa.ad_eigene_rollen (tenant_id, lower(name));

ALTER TABLE openexclusa.ad_eigene_rollen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_eigene_rollen_select ON openexclusa.ad_eigene_rollen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_eigene_rollen_insert ON openexclusa.ad_eigene_rollen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()) AND erstellt_von = openexclusa.current_user_id());
CREATE POLICY ad_eigene_rollen_update ON openexclusa.ad_eigene_rollen FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_eigene_rollen_delete ON openexclusa.ad_eigene_rollen FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, DELETE ON openexclusa.ad_eigene_rollen TO openexclusa_app;
GRANT INSERT (tenant_id, name, beschreibung, aktionen, ous, erstellt_von) ON openexclusa.ad_eigene_rollen TO openexclusa_app;
GRANT UPDATE (name, beschreibung, aktionen, ous) ON openexclusa.ad_eigene_rollen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_eigene_rollen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.id = OLD.tenant_id) THEN
            PERFORM openexclusa.audit_write(OLD.tenant_id, 'ad.rolle.entfernt', jsonb_build_object('rolle', OLD.name));
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF (SELECT count(*) FROM openexclusa.ad_eigene_rollen WHERE tenant_id = NEW.tenant_id) > 50 THEN
            RAISE EXCEPTION 'Höchstens 50 eigene Rollen je Mandant.' USING ERRCODE = '23514';
        END IF;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.rolle.angelegt',
            jsonb_build_object('rolle', NEW.name, 'aktionen', NEW.aktionen, 'bereiche', cardinality(NEW.ous)));
        RETURN NEW;
    END IF;
    IF NEW.tenant_id <> OLD.tenant_id THEN
        RAISE EXCEPTION 'Der Mandant einer Rolle ändert sich nicht.' USING ERRCODE = '23514';
    END IF;
    IF (NEW.name, NEW.beschreibung, NEW.aktionen, NEW.ous) IS DISTINCT FROM (OLD.name, OLD.beschreibung, OLD.aktionen, OLD.ous) THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.rolle.geaendert',
            jsonb_build_object('rolle', NEW.name, 'vorher', jsonb_build_object('name', OLD.name, 'aktionen', OLD.aktionen, 'bereiche', cardinality(OLD.ous)),
                               'nachher', jsonb_build_object('name', NEW.name, 'aktionen', NEW.aktionen, 'bereiche', cardinality(NEW.ous))));
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_eigene_rollen_audit() FROM PUBLIC;
CREATE TRIGGER ad_eigene_rollen_audit AFTER INSERT OR UPDATE OR DELETE ON openexclusa.ad_eigene_rollen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_eigene_rollen_audit();

-- Wer eine eigene Rolle hat: von Hand zugewiesen oder über eine Gruppe des
-- Verzeichnisses (dann pflegt der Abgleich bei der Anmeldung den Eintrag).
CREATE TABLE openexclusa.ad_eigene_rollen_personen (
    rolle_id uuid NOT NULL REFERENCES openexclusa.ad_eigene_rollen (id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES openexclusa.users (id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    quelle text DEFAULT 'hand' NOT NULL,
    seit timestamp with time zone DEFAULT now() NOT NULL,
    PRIMARY KEY (rolle_id, user_id),
    CONSTRAINT ad_eigene_rollen_personen_quelle_check CHECK (quelle IN ('hand', 'verzeichnis'))
);
CREATE INDEX ad_eigene_rollen_personen_user ON openexclusa.ad_eigene_rollen_personen (user_id, tenant_id);
ALTER TABLE openexclusa.ad_eigene_rollen_personen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_eigene_rollen_personen_select ON openexclusa.ad_eigene_rollen_personen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT ON openexclusa.ad_eigene_rollen_personen TO openexclusa_app;

-- Zuweisen von Hand: nur Admins des Mandanten, nur an Konten ohne höhere
-- Rolle dort. Hat das Konto im Mandanten noch gar keine Rolle, bekommt es
-- „Leser“ (ohne die liest es nichts).
CREATE FUNCTION openexclusa.ad_eigene_rolle_zuweisen(p_rolle uuid, p_user uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.ad_eigene_rollen;
    hat text;
    wer text;
BEGIN
    SELECT * INTO r FROM openexclusa.ad_eigene_rollen WHERE id = p_rolle;
    IF NOT FOUND OR r.tenant_id NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    SELECT u.email::text INTO wer FROM openexclusa.users u WHERE u.id = p_user AND NOT u.disabled
       AND (u.tenant_id IN (SELECT openexclusa.visible_tenants()) OR openexclusa.person_in_tenant(u.id, r.tenant_id));
    IF wer IS NULL THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF p_user = openexclusa.current_user_id() THEN
        RAISE EXCEPTION 'Die eigene Rolle ändert man nicht selbst.' USING ERRCODE = '22023';
    END IF;
    SELECT (array_agg(a.role ORDER BY CASE a.role WHEN 'admin' THEN 1 WHEN 'verwalter' THEN 2 WHEN 'leser' THEN 3 ELSE 4 END))[1] INTO hat
      FROM openexclusa.role_assignments a JOIN openexclusa.tenant_closure c ON c.ancestor = a.tenant_id
     WHERE a.user_id = p_user AND c.descendant = r.tenant_id;
    IF hat IN ('admin', 'verwalter') THEN
        RAISE EXCEPTION 'Dieses Konto hat in diesem Mandanten schon mehr Rechte, als eine eigene Rolle geben kann.' USING ERRCODE = '22023';
    END IF;
    IF hat IS DISTINCT FROM 'leser' THEN
        IF EXISTS (SELECT 1 FROM openexclusa.role_assignments a WHERE a.user_id = p_user AND a.tenant_id = r.tenant_id) THEN
            RAISE EXCEPTION 'Dieses Konto hat in diesem Mandanten eine andere Rolle. Bitte zuerst dort die Rolle „Leser“ geben.' USING ERRCODE = '22023';
        END IF;
        INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES (p_user, r.tenant_id, 'leser');
    END IF;
    INSERT INTO openexclusa.ad_eigene_rollen_personen (rolle_id, user_id, tenant_id, quelle) VALUES (p_rolle, p_user, r.tenant_id, 'hand')
    ON CONFLICT (rolle_id, user_id) DO UPDATE SET quelle = 'hand';
    PERFORM openexclusa.audit_write(r.tenant_id, 'ad.rolle.zugewiesen', jsonb_build_object('rolle', r.name, 'konto', wer));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_eigene_rolle_zuweisen(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_eigene_rolle_zuweisen(uuid, uuid) TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_eigene_rolle_entziehen(p_rolle uuid, p_user uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.ad_eigene_rollen;
    wer text;
BEGIN
    SELECT * INTO r FROM openexclusa.ad_eigene_rollen WHERE id = p_rolle;
    IF NOT FOUND OR r.tenant_id NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    DELETE FROM openexclusa.ad_eigene_rollen_personen WHERE rolle_id = p_rolle AND user_id = p_user;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    SELECT u.email::text INTO wer FROM openexclusa.users u WHERE u.id = p_user;
    PERFORM openexclusa.audit_write(r.tenant_id, 'ad.rolle.entzogen', jsonb_build_object('rolle', r.name, 'konto', coalesce(wer, '')));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_eigene_rolle_entziehen(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_eigene_rolle_entziehen(uuid, uuid) TO openexclusa_app;

-- Was die angemeldete Person über eigene Rollen in diesem Mandanten darf:
-- alle Aktionen ihrer Rollen zusammen; der Bereich ist leer („alle
-- freigegebenen OUs“), sobald eine ihrer Rollen keinen Bereich hat. Zählt nur
-- für Leser; Verwalter und Admins brauchen es nicht, alle anderen bekommen
-- nichts.
CREATE FUNCTION openexclusa.ad_eigene_rechte(p_tenant uuid)
    RETURNS TABLE(aktionen text[], ous bytea[], rollen text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT coalesce((SELECT array_agg(DISTINCT a) FROM openexclusa.ad_eigene_rollen r
                       JOIN openexclusa.ad_eigene_rollen_personen p ON p.rolle_id = r.id, unnest(r.aktionen) a
                      WHERE r.tenant_id = p_tenant AND p.user_id = openexclusa.current_user_id()), '{}'),
           CASE WHEN EXISTS (SELECT 1 FROM openexclusa.ad_eigene_rollen r JOIN openexclusa.ad_eigene_rollen_personen p ON p.rolle_id = r.id
                              WHERE r.tenant_id = p_tenant AND p.user_id = openexclusa.current_user_id() AND cardinality(r.ous) = 0)
                THEN '{}'::bytea[]
                ELSE coalesce((SELECT array_agg(DISTINCT o) FROM openexclusa.ad_eigene_rollen r
                                 JOIN openexclusa.ad_eigene_rollen_personen p ON p.rolle_id = r.id, unnest(r.ous) o
                                WHERE r.tenant_id = p_tenant AND p.user_id = openexclusa.current_user_id()), '{}') END,
           coalesce((SELECT array_agg(r.name ORDER BY r.name) FROM openexclusa.ad_eigene_rollen r
                       JOIN openexclusa.ad_eigene_rollen_personen p ON p.rolle_id = r.id
                      WHERE r.tenant_id = p_tenant AND p.user_id = openexclusa.current_user_id()), '{}')
     WHERE openexclusa.ad_rolle(p_tenant) = 'leser'
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_eigene_rechte(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_eigene_rechte(uuid) TO openexclusa_app;

-- Eine Frage, eine Antwort: Darf die angemeldete Person diese Aktion in
-- diesem Mandanten? Verwalter und Admins wie bisher alles aus der Liste,
-- Leser nur, was ihre eigenen Rollen nennen.
CREATE FUNCTION openexclusa.ad_darf(p_tenant uuid, p_aktion text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT CASE coalesce(openexclusa.ad_rolle(p_tenant), '')
        WHEN 'admin' THEN true
        WHEN 'verwalter' THEN true
        WHEN 'leser' THEN EXISTS (SELECT 1 FROM openexclusa.ad_eigene_rechte(p_tenant) e WHERE p_aktion = ANY (e.aktionen))
        ELSE false END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_darf(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_darf(uuid, text) TO openexclusa_app;

-- Protokoll einer Änderung im Verzeichnis: wie bisher nur Aktionen „ad.*“,
-- jetzt auch von Lesern mit einer eigenen Rolle (sie ändern ja etwas).
CREATE OR REPLACE FUNCTION openexclusa.ad_protokoll(p_tenant uuid, p_action text, p_details jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF coalesce(openexclusa.ad_rolle(p_tenant), '') NOT IN ('admin', 'verwalter')
       AND NOT EXISTS (SELECT 1 FROM openexclusa.ad_eigene_rechte(p_tenant) e WHERE cardinality(e.aktionen) > 0) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_action !~ '^ad\.[a-z0-9_.]{1,60}$' THEN
        RAISE EXCEPTION 'ungültige Aktion' USING ERRCODE = '22023';
    END IF;
    PERFORM openexclusa.audit_write(p_tenant, p_action, p_details);
END
$$;

-- Vier-Augen: Auch wer über eine eigene Rolle handelt, stellt eine Anfrage,
-- wenn die Aktion eine zweite Person braucht, und sieht seine eigenen
-- Anfragen. Bestätigen bleibt Verwaltern und Admins vorbehalten.
CREATE POLICY ad_bestaetigungen_insert_eigene ON openexclusa.ad_bestaetigungen FOR INSERT TO openexclusa_app
    WITH CHECK (openexclusa.ad_darf(tenant_id, art) AND beantragt_von = openexclusa.current_user_id()
                AND status = 'offen' AND entschieden_von IS NULL);
CREATE POLICY ad_bestaetigungen_select_eigene ON openexclusa.ad_bestaetigungen FOR SELECT TO openexclusa_app
    USING (beantragt_von = openexclusa.current_user_id() AND tenant_id IN (SELECT openexclusa.visible_tenants()));

-- ---------------------------------------------------------------------------
-- Gruppe des Verzeichnisses → eigene Rolle: eine Zuordnung Gruppe → „Leser“
-- kann zusätzlich eine eigene Rolle desselben Mandanten nennen. Der Abgleich
-- bei der Anmeldung trägt die Mitglieder ein und wieder aus.
ALTER TABLE openexclusa.directory_groups
    ADD COLUMN eigene_rolle uuid REFERENCES openexclusa.ad_eigene_rollen (id) ON DELETE CASCADE,
    ADD CONSTRAINT directory_groups_eigene_rolle_check CHECK (eigene_rolle IS NULL OR role = 'leser');

CREATE FUNCTION openexclusa.directory_user_eigene_rollen(p_directory uuid, p_user uuid, p_groups text[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    soll uuid[];
BEGIN
    IF openexclusa.current_user_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Der Abgleich läuft ohne Benutzerkontext.' USING ERRCODE = '42501';
    END IF;
    IF p_user IS NULL OR NOT EXISTS (SELECT 1 FROM openexclusa.users u WHERE u.id = p_user AND u.directory_id = p_directory) THEN
        RETURN;
    END IF;
    -- Soll: eigene Rollen der Gruppen, in denen die Person ist, sofern die
    -- Rolle zum Zielmandanten der Zuordnung gehört.
    SELECT coalesce(array_agg(DISTINCT r.id), '{}') INTO soll
      FROM openexclusa.directory_groups g JOIN openexclusa.ad_eigene_rollen r ON r.id = g.eigene_rolle AND r.tenant_id = g.target_tenant
     WHERE g.directory_id = p_directory AND lower(g.group_dn) = ANY (SELECT lower(x) FROM unnest(coalesce(p_groups, '{}')) x);
    DELETE FROM openexclusa.ad_eigene_rollen_personen p
     WHERE p.user_id = p_user AND p.quelle = 'verzeichnis' AND NOT (p.rolle_id = ANY (soll));
    INSERT INTO openexclusa.ad_eigene_rollen_personen (rolle_id, user_id, tenant_id, quelle)
    SELECT r.id, p_user, r.tenant_id, 'verzeichnis' FROM openexclusa.ad_eigene_rollen r WHERE r.id = ANY (soll)
    ON CONFLICT (rolle_id, user_id) DO NOTHING;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.directory_user_eigene_rollen(uuid, uuid, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.directory_user_eigene_rollen(uuid, uuid, text[]) TO openexclusa_dienst;

-- ---------------------------------------------------------------------------
-- Gruppen im Verzeichnis anlegen: nur Admins, mit einem Präfix je Mandant,
-- damit neue Gruppen als von OpenExclusa angelegt erkennbar sind und keinen
-- Namen bekommen, der im Verzeichnis eine besondere Bedeutung hat.
CREATE TABLE openexclusa.ad_gruppen_einstellungen (
    tenant_id uuid NOT NULL PRIMARY KEY REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    praefix text DEFAULT 'OE-' NOT NULL,
    CONSTRAINT ad_gruppen_einstellungen_check CHECK (praefix ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,15}$')
);
ALTER TABLE openexclusa.ad_gruppen_einstellungen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_gruppen_einstellungen_select ON openexclusa.ad_gruppen_einstellungen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter'])));
CREATE POLICY ad_gruppen_einstellungen_insert ON openexclusa.ad_gruppen_einstellungen FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
CREATE POLICY ad_gruppen_einstellungen_update ON openexclusa.ad_gruppen_einstellungen FOR UPDATE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants())) WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, INSERT, UPDATE ON openexclusa.ad_gruppen_einstellungen TO openexclusa_app;
