-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Verbund: Verbindungen zu anderen Programmen über Antrag und Antwort
-- (docs/verbund.md). Ein Antrag ist erst ein Vorschlag. Rechte, Mandant und
-- Schlüssel entstehen erst, wenn ein Admin mit frischem Code bestätigt.
--
--   anbieter       wir haben, was der andere will, und stellen den Schlüssel aus
--   antragsteller  wir wollen etwas vom anderen
--
-- Zustände: vorschlag → (bestaetigt →) verbunden → getrennt; oder abgelehnt.
-- „Abgelaufen“ ergibt sich aus expires_at.
--
-- Wer was darf: Admins des Hauptmandanten und der Betreiber sehen alles. Admins
-- eines Untermandanten sehen nur, was ihrem Mandanten zugeordnet ist, und
-- bestätigen erst, wenn der Betreiber es für genau diesen Mandanten freigibt.

CREATE TABLE openexclusa.verbund (
    id          text PRIMARY KEY CHECK (id ~ '^[A-Za-z0-9_-]{22}$'),
    role        text NOT NULL CHECK (role IN ('anbieter', 'antragsteller')),
    kind        text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9-]{2,39}$'),
    -- Das andere Programm. Beim Antragsteller fehlt die Adresse, bis sie der
    -- Einrichter oder die Antwort nennt.
    product     text NOT NULL CHECK (product ~ '^[a-z][a-z0-9]{2,39}$'),
    name        text CHECK (name IS NULL OR (char_length(name) BETWEEN 1 AND 100 AND name !~ '[[:cntrl:]]')),
    url         text CHECK (url IS NULL OR (char_length(url) <= 300 AND url ~ '^https://[^[:space:][:cntrl:]]+$')),
    ca_pem      text CHECK (ca_pem IS NULL OR char_length(ca_pem) <= 16384),
    request     text NOT NULL CHECK (octet_length(request) <= 65536),
    -- Privater Schlüssel nur für diesen Antrag, verschlüsselt vom Server;
    -- weg, sobald er nicht mehr gebraucht wird.
    private_enc bytea CHECK (private_enc IS NULL OR octet_length(private_enc) <= 1024),
    answer      text CHECK (answer IS NULL OR octet_length(answer) <= 65536),
    state       text NOT NULL DEFAULT 'vorschlag'
                CHECK (state IN ('vorschlag', 'bestaetigt', 'verbunden', 'abgelehnt', 'getrennt')),
    tenant_id   uuid REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    released    boolean NOT NULL DEFAULT false,
    extras      text[] NOT NULL DEFAULT '{}',
    settings    jsonb NOT NULL DEFAULT '{}',
    -- Was daraus entstand (Schlüssel, Eingang), zum Trennen.
    ref         uuid,
    source      text NOT NULL CHECK (source IN ('befehl', 'oberflaeche')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    decided_at  timestamptz,
    decided_by  uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    CHECK (state NOT IN ('bestaetigt', 'verbunden') OR tenant_id IS NOT NULL)
);
CREATE INDEX verbund_tenant ON openexclusa.verbund (tenant_id);
ALTER TABLE openexclusa.verbund ENABLE ROW LEVEL SECURITY;
-- private_enc liest nur der Dienst.
GRANT SELECT (id, role, kind, product, name, url, ca_pem, request, answer, state, tenant_id, released, extras, settings, ref, source,
              created_at, expires_at, decided_at) ON openexclusa.verbund TO openexclusa_app;
CREATE POLICY verbund_select ON openexclusa.verbund FOR SELECT TO openexclusa_app
    USING (openexclusa.is_root_admin() OR openexclusa.is_platform_operator() OR tenant_id IN (SELECT openexclusa.admin_tenants()));

-- Gemeinsamer Kern (für niemanden direkt ausführbar).
CREATE FUNCTION openexclusa.verbund_insert(p_id text, p_role text, p_kind text, p_product text, p_name text, p_url text, p_ca text,
                                   p_request text, p_private bytea, p_expires timestamptz, p_tenant uuid, p_released boolean,
                                   p_source text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF p_expires <= now() OR p_expires > now() + interval '24 hours 5 minutes' THEN
        RAISE EXCEPTION 'Der Antrag ist abgelaufen.' USING ERRCODE = '23514';
    END IF;
    IF (p_role = 'antragsteller') <> (p_private IS NOT NULL) THEN
        RAISE EXCEPTION 'Antrag unvollständig.' USING ERRCODE = '23514';
    END IF;
    UPDATE openexclusa.verbund SET private_enc = NULL WHERE private_enc IS NOT NULL AND state <> 'verbunden' AND expires_at < now();
    DELETE FROM openexclusa.verbund WHERE state IN ('vorschlag', 'abgelehnt') AND expires_at < now() - interval '30 days';
    IF (SELECT count(*) FROM openexclusa.verbund WHERE state = 'vorschlag' AND expires_at > now()) >= 100 THEN
        RAISE EXCEPTION 'Zu viele offene Anträge. Bitte erst einige bestätigen oder ablehnen.' USING ERRCODE = '23514';
    END IF;
    INSERT INTO openexclusa.verbund (id, role, kind, product, name, url, ca_pem, request, private_enc, tenant_id, released, source, expires_at)
    VALUES (p_id, p_role, p_kind, p_product, p_name, p_url, nullif(p_ca, ''), p_request, p_private, p_tenant, p_released, p_source, p_expires)
    ON CONFLICT (id) DO NOTHING;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Dieser Antrag wurde schon benutzt.' USING ERRCODE = '23514';
    END IF;
    PERFORM openexclusa.audit_write(p_tenant, 'verbund.vorschlag', jsonb_strip_nulls(jsonb_build_object('id', p_id, 'rolle', p_role,
        'art', p_kind, 'programm', p_product, 'adresse', p_url, 'quelle', p_source)));
END
$$;

-- Über die angemeldete Oberfläche: immer für einen Mandanten. Freigegeben ist es
-- nur, wenn ein Admin des Hauptmandanten oder der Betreiber es einspielt.
CREATE FUNCTION openexclusa.verbund_add(p_id text, p_role text, p_kind text, p_product text, p_name text, p_url text, p_ca text,
                                p_request text, p_private bytea, p_expires timestamptz, p_tenant uuid) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    IF p_tenant IS NULL OR p_tenant NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    PERFORM openexclusa.verbund_insert(p_id, p_role, p_kind, p_product, p_name, p_url, p_ca, p_request, p_private, p_expires, p_tenant,
        openexclusa.is_root_admin() OR openexclusa.is_platform_operator(), 'oberflaeche');
END
$$;

-- Über den Befehl auf dem Server: ohne Mandant, den wählt der Admin.
CREATE FUNCTION openexclusa.verbund_dienst_add(p_id text, p_role text, p_kind text, p_product text, p_name text, p_url text, p_ca text,
                                       p_request text, p_private bytea, p_expires timestamptz) RETURNS void
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT openexclusa.verbund_insert(p_id, p_role, p_kind, p_product, p_name, p_url, p_ca, p_request, p_private, p_expires, NULL, false, 'befehl')
$$;

-- Zeile sperren und prüfen, ob die angemeldete Person sie überhaupt sieht.
CREATE FUNCTION openexclusa.verbund_lock(p_id text) RETURNS openexclusa.verbund
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    SELECT * INTO v FROM openexclusa.verbund x WHERE x.id = p_id FOR UPDATE;
    IF v.id IS NULL OR NOT (openexclusa.is_root_admin() OR openexclusa.is_platform_operator()
                            OR coalesce(v.tenant_id IN (SELECT openexclusa.admin_tenants()), false)) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    RETURN v;
END
$$;

-- Antwort des Anbieters ablegen. Hat der Admin die Adresse schon bestätigt oder
-- der Einrichter sie genannt, muss die Antwort von genau dort kommen.
CREATE FUNCTION openexclusa.verbund_answer_store(p_id text, p_answer text, p_product text, p_name text, p_url text, p_ca text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    SELECT * INTO v FROM openexclusa.verbund x WHERE x.id = p_id FOR UPDATE;
    IF v.id IS NULL OR v.role <> 'antragsteller' OR v.product <> p_product THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    IF v.state NOT IN ('vorschlag', 'bestaetigt') OR v.answer IS NOT NULL THEN
        RAISE EXCEPTION 'Diese Antwort wurde schon benutzt.' USING ERRCODE = '23514';
    END IF;
    IF v.expires_at <= now() THEN
        RAISE EXCEPTION 'Der Antrag ist abgelaufen.' USING ERRCODE = '23514';
    END IF;
    IF v.url IS NOT NULL AND (v.url <> p_url OR coalesce(v.ca_pem, '') <> coalesce(p_ca, '')) THEN
        RAISE EXCEPTION 'Die Antwort kommt von einer anderen Adresse oder mit einer anderen Wurzel als erwartet.' USING ERRCODE = '23514';
    END IF;
    UPDATE openexclusa.verbund SET answer = p_answer, url = p_url, ca_pem = nullif(p_ca, ''), name = p_name WHERE id = p_id;
    PERFORM openexclusa.audit_write(v.tenant_id, 'verbund.antwort', jsonb_build_object('id', p_id, 'programm', p_product, 'adresse', p_url));
END
$$;

CREATE FUNCTION openexclusa.verbund_answer(p_id text, p_answer text, p_product text, p_name text, p_url text, p_ca text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    PERFORM openexclusa.verbund_lock(p_id);
    PERFORM openexclusa.verbund_answer_store(p_id, p_answer, p_product, p_name, p_url, p_ca);
END
$$;

CREATE FUNCTION openexclusa.verbund_dienst_answer(p_id text, p_answer text, p_product text, p_name text, p_url text, p_ca text) RETURNS void
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT openexclusa.verbund_answer_store(p_id, p_answer, p_product, p_name, p_url, p_ca)
$$;

-- Bestätigen (nach dem Code). Der Mandant kommt vom Admin, nie aus dem Antrag.
CREATE FUNCTION openexclusa.verbund_decide(p_id text, p_tenant uuid, p_extras text[], p_settings jsonb) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    v := openexclusa.verbund_lock(p_id);
    IF p_tenant IS NULL OR p_tenant NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF NOT openexclusa.is_root_admin() AND (NOT v.released OR v.tenant_id IS DISTINCT FROM p_tenant) THEN
        RAISE EXCEPTION 'Der Betreiber muss diese Verbindung erst für diesen Mandanten freigeben.' USING ERRCODE = '23514';
    END IF;
    IF v.state <> 'vorschlag' THEN
        RAISE EXCEPTION 'Dieser Antrag ist schon entschieden.' USING ERRCODE = '23514';
    END IF;
    IF v.expires_at <= now() THEN
        RAISE EXCEPTION 'Der Antrag ist abgelaufen.' USING ERRCODE = '23514';
    END IF;
    IF v.url IS NULL THEN
        RAISE EXCEPTION 'Erst die Antwort des anderen Programms einspielen, dann bestätigen.' USING ERRCODE = '23514';
    END IF;
    UPDATE openexclusa.verbund SET state = 'bestaetigt', tenant_id = p_tenant, extras = p_extras, settings = p_settings,
           decided_at = now(), decided_by = openexclusa.current_user_id() WHERE id = p_id;
    PERFORM openexclusa.audit_write(p_tenant, 'verbund.bestaetigt', jsonb_build_object('id', p_id, 'art', v.kind, 'programm', v.product,
        'adresse', v.url, 'zusatz', to_jsonb(p_extras)));
END
$$;

-- Anbieter: Schlüssel ist ausgestellt, Antwort liegt (verschlüsselt) bereit.
-- Nur in derselben Transaktion wie die Bestätigung.
CREATE FUNCTION openexclusa.verbund_issued(p_id text, p_answer text, p_ref uuid) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    UPDATE openexclusa.verbund SET state = 'verbunden', answer = p_answer, ref = p_ref
     WHERE id = p_id AND role = 'anbieter' AND state = 'bestaetigt' AND answer IS NULL
       AND decided_by = openexclusa.current_user_id() AND decided_at = now();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
END
$$;

CREATE FUNCTION openexclusa.verbund_reject(p_id text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    v := openexclusa.verbund_lock(p_id);
    IF v.state NOT IN ('vorschlag', 'bestaetigt') THEN
        RAISE EXCEPTION 'Dieser Antrag ist schon entschieden.' USING ERRCODE = '23514';
    END IF;
    UPDATE openexclusa.verbund SET state = 'abgelehnt', private_enc = NULL, decided_at = now(), decided_by = openexclusa.current_user_id() WHERE id = p_id;
    PERFORM openexclusa.audit_write(v.tenant_id, 'verbund.abgelehnt', jsonb_build_object('id', p_id, 'art', v.kind, 'programm', v.product));
END
$$;

-- Der Betreiber gibt einen Vorschlag für genau einen Mandanten frei; dessen Admin
-- bestätigt ihn dann selbst.
CREATE FUNCTION openexclusa.verbund_release(p_id text, p_tenant uuid) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    IF NOT openexclusa.is_platform_operator() THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    v := openexclusa.verbund_lock(p_id);
    IF v.state <> 'vorschlag' THEN
        RAISE EXCEPTION 'Dieser Antrag ist schon entschieden.' USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM openexclusa.tenants t WHERE t.id = p_tenant) THEN
        RAISE EXCEPTION 'nicht gefunden' USING ERRCODE = 'P0002';
    END IF;
    UPDATE openexclusa.verbund SET tenant_id = p_tenant, released = true WHERE id = p_id;
    PERFORM openexclusa.audit_write(p_tenant, 'verbund.freigegeben', jsonb_build_object('id', p_id, 'art', v.kind, 'programm', v.product));
END
$$;

-- Mandanten zur Auswahl: die eigenen; der Betreiber braucht die Namen aller
-- Mandanten, um einen Antrag für einen freizugeben (nur Name und Kennung).
CREATE FUNCTION openexclusa.verbund_tenants() RETURNS TABLE (id uuid, name text, own boolean)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT t.id, t.name::text, t.id IN (SELECT openexclusa.admin_tenants())
      FROM openexclusa.tenants t
     WHERE t.id IN (SELECT openexclusa.admin_tenants()) OR openexclusa.is_platform_operator()
     ORDER BY t.name, t.id
$$;

-- Trennen: nur Admins des Mandanten, dem die Verbindung gehört. Den Schlüssel
-- bzw. die Kopplung nimmt der Server in derselben Transaktion zurück.
CREATE FUNCTION openexclusa.verbund_disconnect(p_id text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    v := openexclusa.verbund_lock(p_id);
    IF v.tenant_id IS NULL OR v.tenant_id NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF v.state <> 'verbunden' THEN
        RAISE EXCEPTION 'Diese Verbindung steht nicht.' USING ERRCODE = '23514';
    END IF;
    UPDATE openexclusa.verbund SET state = 'getrennt', private_enc = NULL, answer = NULL WHERE id = p_id;
    PERFORM openexclusa.audit_write(v.tenant_id, 'verbund.getrennt', jsonb_build_object('id', p_id, 'art', v.kind, 'programm', v.product, 'adresse', v.url));
END
$$;

-- Dienst: alles zu einem Antrag, auch der (verschlüsselte) private Schlüssel.
CREATE FUNCTION openexclusa.verbund_dienst_open(p_id text)
    RETURNS TABLE (role text, kind text, product text, url text, ca_pem text, request text, private_enc bytea, answer text, state text,
                   tenant_id uuid, extras text[], settings jsonb, expired boolean)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT v.role, v.kind, v.product, v.url, v.ca_pem, v.request, v.private_enc, v.answer, v.state, v.tenant_id, v.extras, v.settings,
           v.expires_at <= now()
      FROM openexclusa.verbund v WHERE v.id = p_id
$$;

CREATE FUNCTION openexclusa.verbund_dienst_list()
    RETURNS TABLE (id text, role text, kind text, product text, url text, state text, answered boolean, tenant_id uuid, expires_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT v.id, v.role, v.kind, v.product, v.url,
           CASE WHEN v.state IN ('vorschlag', 'bestaetigt') AND v.expires_at <= now() THEN 'abgelaufen' ELSE v.state END,
           v.answer IS NOT NULL, v.tenant_id, v.expires_at
      FROM openexclusa.verbund v ORDER BY v.created_at, v.id
$$;

-- Kern für das Herstellen beim Antragsteller: nur, was ein Admin bestätigt hat
-- und wofür die Antwort da ist, und nur einmal.
CREATE FUNCTION openexclusa.verbund_take(p_id text) RETURNS openexclusa.verbund
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    SELECT * INTO v FROM openexclusa.verbund x WHERE x.id = p_id FOR UPDATE;
    IF v.id IS NULL OR v.role <> 'antragsteller' OR v.state <> 'bestaetigt' OR v.answer IS NULL THEN
        RAISE EXCEPTION 'Diese Verbindung ist nicht bestätigt.' USING ERRCODE = '23514';
    END IF;
    IF v.expires_at <= now() THEN
        RAISE EXCEPTION 'Der Antrag ist abgelaufen.' USING ERRCODE = '23514';
    END IF;
    UPDATE openexclusa.verbund SET state = 'verbunden', private_enc = NULL, answer = NULL WHERE id = p_id;
    PERFORM openexclusa.audit_write(v.tenant_id, 'verbund.verbunden', jsonb_build_object('id', p_id, 'art', v.kind, 'programm', v.product, 'adresse', v.url));
    RETURN v;
END
$$;

-- Anbindung (Adresse, Wurzel, Schlüssel) aus einer bestätigten Antwort eintragen.
-- Vorhandene Anbindungen bleiben unberührt.
CREATE FUNCTION openexclusa.verbund_dienst_link(p_id text, p_key bytea, p_remote text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
    a openexclusa.ad_anbindungen;
BEGIN
    v := openexclusa.verbund_take(p_id);
    INSERT INTO openexclusa.ad_anbindungen (tenant_id) VALUES (v.tenant_id) ON CONFLICT (tenant_id) DO NOTHING;
    SELECT * INTO a FROM openexclusa.ad_anbindungen x WHERE x.tenant_id = v.tenant_id FOR UPDATE;
    IF (CASE v.kind WHEN 'tickets-person' THEN a.ticket_url WHEN 'geraete-person' THEN a.inventar_url WHEN 'wissen-lesen' THEN a.wiki_url END) <> '' THEN
        RAISE EXCEPTION 'Für diesen Mandanten gibt es schon eine Anbindung an dieses Programm. Bitte erst entfernen.' USING ERRCODE = '23514';
    END IF;
    IF v.kind = 'tickets-person' THEN
        UPDATE openexclusa.ad_anbindungen SET ticket_aktiv = true, ticket_url = v.url, ticket_ca_pem = coalesce(v.ca_pem, ''),
               ticket_schluessel_enc = p_key, updated_at = now() WHERE tenant_id = v.tenant_id;
    ELSIF v.kind = 'geraete-person' THEN
        UPDATE openexclusa.ad_anbindungen SET inventar_aktiv = true, inventar_url = v.url, inventar_ca_pem = coalesce(v.ca_pem, ''),
               inventar_schluessel_enc = p_key, updated_at = now() WHERE tenant_id = v.tenant_id;
    ELSIF v.kind = 'wissen-lesen' THEN
        UPDATE openexclusa.ad_anbindungen SET wiki_aktiv = true, wiki_url = v.url, wiki_ca_pem = coalesce(v.ca_pem, ''),
               wiki_mandant = coalesce(p_remote, ''), wiki_schluessel_enc = p_key, updated_at = now() WHERE tenant_id = v.tenant_id;
    ELSE
        RAISE EXCEPTION 'Diese Verbindung gibt es hier nicht.' USING ERRCODE = '23514';
    END IF;
    PERFORM openexclusa.audit_write(v.tenant_id, 'ad.anbindung.geaendert', jsonb_build_object('art', v.kind, 'adresse', v.url,
        'schluessel', 'neu', 'verbund', v.id));
END
$$;

-- Trennen: nur, was noch auf die Adresse dieser Verbindung zeigt.
CREATE FUNCTION openexclusa.verbund_link_end(p_tenant uuid, p_kind text, p_url text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v_n integer := 0;
BEGIN
    IF p_tenant IS NULL OR p_tenant NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_kind = 'tickets-person' THEN
        UPDATE openexclusa.ad_anbindungen SET ticket_aktiv = false, ticket_url = '', ticket_ca_pem = '', ticket_schluessel_enc = NULL,
               updated_at = now() WHERE tenant_id = p_tenant AND ticket_url = p_url;
    ELSIF p_kind = 'geraete-person' THEN
        UPDATE openexclusa.ad_anbindungen SET inventar_aktiv = false, inventar_url = '', inventar_ca_pem = '', inventar_schluessel_enc = NULL,
               updated_at = now() WHERE tenant_id = p_tenant AND inventar_url = p_url;
    ELSIF p_kind = 'wissen-lesen' THEN
        UPDATE openexclusa.ad_anbindungen SET wiki_aktiv = false, wiki_url = '', wiki_ca_pem = '', wiki_mandant = '', wiki_schluessel_enc = NULL,
               updated_at = now() WHERE tenant_id = p_tenant AND wiki_url = p_url;
    END IF;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    IF v_n > 0 THEN
        PERFORM openexclusa.audit_write(p_tenant, 'ad.anbindung.geaendert', jsonb_build_object('art', p_kind, 'adresse', p_url, 'schluessel', 'entfernt'));
    END IF;
END
$$;

REVOKE ALL ON FUNCTION openexclusa.verbund_insert(text, text, text, text, text, text, text, text, bytea, timestamptz, uuid, boolean, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_add(text, text, text, text, text, text, text, text, bytea, timestamptz, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_dienst_add(text, text, text, text, text, text, text, text, bytea, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_lock(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_answer_store(text, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_answer(text, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_dienst_answer(text, text, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_decide(text, uuid, text[], jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_issued(text, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_reject(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_release(text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_tenants() FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_disconnect(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_dienst_open(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_dienst_list() FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_take(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_dienst_link(text, bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_link_end(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_add(text, text, text, text, text, text, text, text, bytea, timestamptz, uuid) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_answer(text, text, text, text, text, text) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_decide(text, uuid, text[], jsonb) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_issued(text, text, uuid) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_reject(text) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_release(text, uuid) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_tenants() TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_disconnect(text) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_dienst_add(text, text, text, text, text, text, text, text, bytea, timestamptz) TO openexclusa_dienst;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_dienst_answer(text, text, text, text, text, text) TO openexclusa_dienst;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_dienst_open(text) TO openexclusa_dienst;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_dienst_list() TO openexclusa_dienst;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_link_end(uuid, text, text) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_dienst_link(text, bytea, text) TO openexclusa_dienst;
