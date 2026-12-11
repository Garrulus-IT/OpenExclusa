-- SPDX-License-Identifier: AGPL-3.0-only

-- Gruppen mit Besitzer: Ein Admin trägt für eine Gruppe Personen ein, die
-- Aufnahmen genehmigen (auch Leitungen ohne Zugriff aufs Verzeichnis). Wer
-- nicht selbst Besitzer ist und ein Konto in eine solche Gruppe aufnimmt,
-- stellt eine Anfrage; erst wenn ein Besitzer zustimmt, führt der Server die
-- Aufnahme im Namen der anfragenden Person aus, mit ihren Rechten und den
-- Prüfungen des Schutzes. Entfernen braucht keine Zustimmung.

CREATE TABLE openexclusa.ad_gruppen_besitzer (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    gruppe_guid bytea NOT NULL,
    gruppe_dn text NOT NULL,
    user_id uuid NOT NULL REFERENCES openexclusa.users (id) ON DELETE CASCADE,
    erstellt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    erstellt_am timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ad_gruppen_besitzer_guid_check CHECK (octet_length(gruppe_guid) = 16),
    CONSTRAINT ad_gruppen_besitzer_dn_check CHECK (char_length(gruppe_dn) BETWEEN 1 AND 1000 AND gruppe_dn !~ '[[:cntrl:]]'),
    CONSTRAINT ad_gruppen_besitzer_einmal UNIQUE (directory_id, gruppe_guid, user_id)
);
CREATE INDEX ad_gruppen_besitzer_person ON openexclusa.ad_gruppen_besitzer (user_id);

ALTER TABLE openexclusa.ad_gruppen_besitzer ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_gruppen_besitzer_select ON openexclusa.ad_gruppen_besitzer FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter', 'leser']))
           OR user_id = openexclusa.current_user_id());
CREATE POLICY ad_gruppen_besitzer_insert ON openexclusa.ad_gruppen_besitzer FOR INSERT TO openexclusa_app
    WITH CHECK (tenant_id IN (SELECT openexclusa.admin_tenants())
                AND erstellt_von = openexclusa.current_user_id()
                AND directory_id IN (SELECT a.id FROM openexclusa.ad_anbindung(tenant_id) a)
                AND openexclusa.person_in_tenant(user_id, tenant_id));
CREATE POLICY ad_gruppen_besitzer_delete ON openexclusa.ad_gruppen_besitzer FOR DELETE TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT, DELETE ON openexclusa.ad_gruppen_besitzer TO openexclusa_app;
GRANT INSERT (tenant_id, directory_id, gruppe_guid, gruppe_dn, user_id, erstellt_von) ON openexclusa.ad_gruppen_besitzer TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_gruppen_besitzer_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    r openexclusa.ad_gruppen_besitzer;
BEGIN
    IF TG_OP = 'INSERT' THEN
        r := NEW;
        IF (SELECT count(*) FROM openexclusa.ad_gruppen_besitzer b
             WHERE b.directory_id = NEW.directory_id AND b.gruppe_guid = NEW.gruppe_guid) > 10 THEN
            RAISE EXCEPTION 'Höchstens 10 Besitzer je Gruppe.' USING ERRCODE = '23514';
        END IF;
    ELSE
        r := OLD;
        IF NOT EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.id = OLD.tenant_id) THEN
            RETURN OLD;
        END IF;
    END IF;
    PERFORM openexclusa.audit_write(r.tenant_id,
        CASE TG_OP WHEN 'INSERT' THEN 'ad.gruppe.besitzer_eingetragen' ELSE 'ad.gruppe.besitzer_entfernt' END,
        jsonb_build_object('gruppe', r.gruppe_dn, 'gruppe_id', openexclusa.ad_guid_text(r.gruppe_guid), 'person', r.user_id));
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_besitzer_audit() FROM PUBLIC;
CREATE TRIGGER ad_gruppen_besitzer_audit AFTER INSERT OR DELETE ON openexclusa.ad_gruppen_besitzer
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_gruppen_besitzer_audit();

-- Besitzer einer Gruppe mit Namen: für alle mit Zugriff aufs Verzeichnis im
-- Mandanten und für Besitzer selbst.
CREATE FUNCTION openexclusa.ad_gruppen_besitzer_liste(p_tenant uuid, p_gruppe bytea)
    RETURNS TABLE(user_id uuid, name text, email text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT b.user_id, u.display_name, u.email
      FROM openexclusa.ad_gruppen_besitzer b JOIN openexclusa.users u ON u.id = b.user_id
     WHERE b.tenant_id = p_tenant AND b.gruppe_guid = p_gruppe
       AND (openexclusa.ad_rolle(p_tenant) IN ('admin', 'verwalter', 'leser')
            OR EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer x
                        WHERE x.tenant_id = p_tenant AND x.gruppe_guid = p_gruppe AND x.user_id = openexclusa.current_user_id()))
     ORDER BY u.display_name, u.email
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_besitzer_liste(uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_gruppen_besitzer_liste(uuid, bytea) TO openexclusa_app;

-- ---------------------------------------------------------------------------
-- Anfragen auf Aufnahme in eine Gruppe mit Besitzer.

CREATE TABLE openexclusa.ad_gruppen_anfragen (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    directory_id uuid NOT NULL REFERENCES openexclusa.directories (id) ON DELETE CASCADE,
    gruppe_guid bytea NOT NULL,
    gruppe_dn text NOT NULL,
    konto_guid bytea NOT NULL,
    konto_dn text NOT NULL,
    konto_name text NOT NULL,
    daten jsonb DEFAULT '{}' NOT NULL,
    status text DEFAULT 'offen' NOT NULL,
    beantragt_von uuid NOT NULL REFERENCES openexclusa.users (id),
    beantragt_am timestamp with time zone DEFAULT now() NOT NULL,
    entschieden_von uuid REFERENCES openexclusa.users (id),
    entschieden_am timestamp with time zone,
    ergebnis jsonb DEFAULT '{}' NOT NULL,
    CONSTRAINT ad_gruppen_anfragen_guid_check CHECK (octet_length(gruppe_guid) = 16 AND octet_length(konto_guid) = 16),
    CONSTRAINT ad_gruppen_anfragen_text_check CHECK (char_length(gruppe_dn) BETWEEN 1 AND 1000 AND char_length(konto_dn) BETWEEN 1 AND 1000
        AND char_length(konto_name) <= 300 AND konto_name !~ '[[:cntrl:]]'),
    CONSTRAINT ad_gruppen_anfragen_daten_check CHECK (jsonb_typeof(daten) = 'object' AND octet_length(daten::text) <= 2048),
    CONSTRAINT ad_gruppen_anfragen_status_check CHECK (status IN ('offen', 'genehmigt', 'erledigt', 'fehler', 'abgelehnt', 'zurueckgezogen', 'abgelaufen'))
);
-- Je Konto und Gruppe höchstens eine offene Anfrage.
CREATE UNIQUE INDEX ad_gruppen_anfragen_offen ON openexclusa.ad_gruppen_anfragen (directory_id, konto_guid, gruppe_guid)
    WHERE status IN ('offen', 'genehmigt');
CREATE INDEX ad_gruppen_anfragen_tenant ON openexclusa.ad_gruppen_anfragen (tenant_id, beantragt_am);

ALTER TABLE openexclusa.ad_gruppen_anfragen ENABLE ROW LEVEL SECURITY;
CREATE POLICY ad_gruppen_anfragen_select ON openexclusa.ad_gruppen_anfragen FOR SELECT TO openexclusa_app
    USING (tenant_id IN (SELECT openexclusa.tenants_with_role(ARRAY['admin', 'verwalter']))
           OR beantragt_von = openexclusa.current_user_id()
           OR EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                       WHERE b.directory_id = ad_gruppen_anfragen.directory_id AND b.gruppe_guid = ad_gruppen_anfragen.gruppe_guid
                         AND b.user_id = openexclusa.current_user_id()));
-- Stellen darf, wer in diesem Mandanten Gruppen ändern darf, nur für eine
-- Gruppe mit Besitzer und nur, wenn er selbst nicht Besitzer ist.
CREATE POLICY ad_gruppen_anfragen_insert ON openexclusa.ad_gruppen_anfragen FOR INSERT TO openexclusa_app
    WITH CHECK (beantragt_von = openexclusa.current_user_id() AND status = 'offen'
                AND openexclusa.ad_darf(tenant_id, 'gruppe')
                AND directory_id IN (SELECT a.id FROM openexclusa.ad_anbindung(tenant_id) a)
                AND EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                             WHERE b.directory_id = ad_gruppen_anfragen.directory_id AND b.gruppe_guid = ad_gruppen_anfragen.gruppe_guid)
                AND NOT EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                                 WHERE b.directory_id = ad_gruppen_anfragen.directory_id AND b.gruppe_guid = ad_gruppen_anfragen.gruppe_guid
                                   AND b.user_id = openexclusa.current_user_id()));
GRANT SELECT ON openexclusa.ad_gruppen_anfragen TO openexclusa_app;
GRANT INSERT (tenant_id, directory_id, gruppe_guid, gruppe_dn, konto_guid, konto_dn, konto_name, daten, beantragt_von)
    ON openexclusa.ad_gruppen_anfragen TO openexclusa_app;

CREATE FUNCTION openexclusa.ad_gruppen_anfragen_audit() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF (SELECT count(*) FROM openexclusa.ad_gruppen_anfragen a WHERE a.tenant_id = NEW.tenant_id AND a.status = 'offen') > 2000 THEN
            RAISE EXCEPTION 'Höchstens 2000 offene Anfragen an Besitzer je Mandant.' USING ERRCODE = '23514';
        END IF;
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.gruppe.anfrage_gestellt',
            jsonb_build_object('anfrage', NEW.id, 'gruppe', NEW.gruppe_dn, 'konto', NEW.konto_dn, 'anmeldename', NEW.konto_name, 'daten', NEW.daten));
    ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
        PERFORM openexclusa.audit_write(NEW.tenant_id, 'ad.gruppe.anfrage_' || NEW.status,
            jsonb_build_object('anfrage', NEW.id, 'gruppe', NEW.gruppe_dn, 'konto', NEW.konto_dn, 'anmeldename', NEW.konto_name,
                               'beantragt_von', NEW.beantragt_von, 'entschieden_von', NEW.entschieden_von, 'ergebnis', NEW.ergebnis));
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_anfragen_audit() FROM PUBLIC;
CREATE TRIGGER ad_gruppen_anfragen_audit AFTER INSERT OR UPDATE ON openexclusa.ad_gruppen_anfragen
    FOR EACH ROW EXECUTE FUNCTION openexclusa.ad_gruppen_anfragen_audit();

-- Entscheiden: nur ein Besitzer der Gruppe, nie die anfragende Person, nur
-- offene Anfragen und höchstens 14 Tage nach dem Stellen. Liefert, was der
-- Server zum Ausführen braucht.
CREATE FUNCTION openexclusa.ad_gruppen_anfrage_entscheiden(p_id uuid, p_ja boolean, p_text text)
    RETURNS TABLE(tenant_id uuid, beantragt_von uuid, konto_guid bytea, gruppe_guid bytea, daten jsonb)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    a openexclusa.ad_gruppen_anfragen;
    ich uuid := openexclusa.current_user_id();
BEGIN
    SELECT * INTO a FROM openexclusa.ad_gruppen_anfragen x WHERE x.id = p_id FOR UPDATE;
    IF NOT FOUND OR ich IS NULL OR NOT EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                     WHERE b.directory_id = a.directory_id AND b.gruppe_guid = a.gruppe_guid AND b.user_id = ich) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF a.beantragt_von = ich THEN
        RAISE EXCEPTION 'Über die eigene Anfrage entscheidet eine andere Person.' USING ERRCODE = '42501';
    END IF;
    IF a.status <> 'offen' THEN
        RAISE EXCEPTION 'Über diese Anfrage ist schon entschieden.' USING ERRCODE = '55000';
    END IF;
    IF char_length(coalesce(p_text, '')) > 500 OR coalesce(p_text, '') ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Ungültiger Text' USING ERRCODE = '22023';
    END IF;
    IF a.beantragt_am < now() - interval '14 days' THEN
        UPDATE openexclusa.ad_gruppen_anfragen SET status = 'abgelaufen', entschieden_am = now() WHERE id = p_id;
        RETURN;
    END IF;
    UPDATE openexclusa.ad_gruppen_anfragen
       SET status = CASE WHEN p_ja THEN 'genehmigt' ELSE 'abgelehnt' END, entschieden_von = ich, entschieden_am = now(),
           ergebnis = CASE WHEN coalesce(p_text, '') = '' THEN '{}'::jsonb ELSE jsonb_build_object('text', p_text) END
     WHERE id = p_id;
    IF p_ja THEN
        RETURN QUERY SELECT a.tenant_id, a.beantragt_von, a.konto_guid, a.gruppe_guid, a.daten;
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_anfrage_entscheiden(uuid, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_gruppen_anfrage_entscheiden(uuid, boolean, text) TO openexclusa_app;

-- Ergebnis der Ausführung: nur die Person, die eben zugestimmt hat.
CREATE FUNCTION openexclusa.ad_gruppen_anfrage_ergebnis(p_id uuid, p_ok boolean, p_ergebnis jsonb) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_gruppen_anfragen
       SET status = CASE WHEN p_ok THEN 'erledigt' ELSE 'fehler' END, ergebnis = ergebnis || coalesce(p_ergebnis, '{}'::jsonb)
     WHERE id = p_id AND status = 'genehmigt' AND entschieden_von = openexclusa.current_user_id();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_anfrage_ergebnis(uuid, boolean, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_gruppen_anfrage_ergebnis(uuid, boolean, jsonb) TO openexclusa_app;

-- Zurückziehen: die anfragende Person oder ein Admin, nur offene Anfragen.
CREATE FUNCTION openexclusa.ad_gruppen_anfrage_zurueckziehen(p_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    UPDATE openexclusa.ad_gruppen_anfragen a SET status = 'zurueckgezogen', entschieden_am = now()
     WHERE a.id = p_id AND a.status = 'offen'
       AND (a.beantragt_von = openexclusa.current_user_id() OR a.tenant_id IN (SELECT openexclusa.admin_tenants()));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_anfrage_zurueckziehen(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_gruppen_anfrage_zurueckziehen(uuid) TO openexclusa_app;

-- Anfragen einer Person mit Namen: was sie als Besitzer entscheidet, was sie
-- selbst gestellt hat, und für Admins und Verwalter alle des Mandanten.
-- Offene Anfragen über 14 Tage gelten als abgelaufen.
CREATE FUNCTION openexclusa.ad_gruppen_anfragen_liste(p_tenant uuid)
    RETURNS TABLE(id uuid, sicht text, gruppe_dn text, gruppe_guid bytea, konto_dn text, konto_guid bytea, konto_name text, daten jsonb,
                  status text, beantragt_von text, beantragt_am timestamp with time zone, entschieden_von text,
                  entschieden_am timestamp with time zone, ergebnis jsonb, besitzer text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT a.id,
           CASE WHEN EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                              WHERE b.directory_id = a.directory_id AND b.gruppe_guid = a.gruppe_guid AND b.user_id = openexclusa.current_user_id())
                     AND a.beantragt_von <> openexclusa.current_user_id() THEN 'besitzer'
                WHEN a.beantragt_von = openexclusa.current_user_id() THEN 'eigen'
                ELSE 'it' END,
           a.gruppe_dn, a.gruppe_guid, a.konto_dn, a.konto_guid, a.konto_name, a.daten,
           CASE WHEN a.status = 'offen' AND a.beantragt_am < now() - interval '14 days' THEN 'abgelaufen' ELSE a.status END,
           coalesce(nullif(v.display_name, ''), v.email), a.beantragt_am,
           coalesce(nullif(e.display_name, ''), e.email), a.entschieden_am, a.ergebnis,
           ARRAY(SELECT coalesce(nullif(u.display_name, ''), u.email) FROM openexclusa.ad_gruppen_besitzer b JOIN openexclusa.users u ON u.id = b.user_id
                  WHERE b.directory_id = a.directory_id AND b.gruppe_guid = a.gruppe_guid AND b.user_id <> a.beantragt_von ORDER BY 1)
      FROM openexclusa.ad_gruppen_anfragen a
      JOIN openexclusa.users v ON v.id = a.beantragt_von
      LEFT JOIN openexclusa.users e ON e.id = a.entschieden_von
     WHERE a.tenant_id = p_tenant
       AND a.beantragt_am > now() - interval '60 days'
       AND (a.beantragt_von = openexclusa.current_user_id()
            OR EXISTS (SELECT 1 FROM openexclusa.ad_gruppen_besitzer b
                        WHERE b.directory_id = a.directory_id AND b.gruppe_guid = a.gruppe_guid AND b.user_id = openexclusa.current_user_id())
            OR openexclusa.ad_rolle(p_tenant) IN ('admin', 'verwalter'))
     ORDER BY (a.status = 'offen') DESC, a.beantragt_am DESC
     LIMIT 200
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_gruppen_anfragen_liste(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_gruppen_anfragen_liste(uuid) TO openexclusa_app;
