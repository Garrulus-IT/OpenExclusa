-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Erscheinungsbild: Vorgabe der Installation (tenant_id NULL, nur Betreiber)
-- und je Mandant (nur Admins). Jede Speicherung ist eine Version mit
-- Audit-Eintrag; je Ebene bleiben die letzten zehn zum Zurückholen. Die
-- Daten (ohne Logo-Bytes) stehen als JSON wie in erscheinungsbild.json; Logos
-- sind schon geprüft und neu geschrieben (internal/marke).

CREATE TABLE openexclusa.brand_versions (
    id uuid DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    tenant_id uuid REFERENCES openexclusa.tenants (id) ON DELETE CASCADE,
    version integer NOT NULL,
    data jsonb NOT NULL,
    logo bytea,
    logo_dark bytea,
    -- weitere Dateien (Schriften, Favicon, Bild der Anmeldeseite): Name → Bytes (Base64)
    dateien jsonb DEFAULT '{}' NOT NULL,
    derivation integer NOT NULL,
    action text NOT NULL,
    restored_from integer,
    created_by uuid REFERENCES openexclusa.users (id) ON DELETE SET NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT brand_versions_data_check CHECK (jsonb_typeof(data) = 'object' AND octet_length(data::text) <= 32768),
    CONSTRAINT brand_versions_dateien_check CHECK (jsonb_typeof(dateien) = 'object' AND octet_length(dateien::text) <= 4194304),
    CONSTRAINT brand_versions_logo_check CHECK (coalesce(octet_length(logo), 0) <= 524288 AND coalesce(octet_length(logo_dark), 0) <= 524288),
    CONSTRAINT brand_versions_action_check CHECK (action IN ('gespeichert', 'eingespielt', 'zurueckgeholt', 'zurueckgesetzt'))
);
CREATE UNIQUE INDEX brand_versions_scope ON openexclusa.brand_versions
    (coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), version);

ALTER TABLE openexclusa.brand_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY brand_versions_select ON openexclusa.brand_versions FOR SELECT TO openexclusa_app
    USING ((tenant_id IS NULL AND openexclusa.is_platform_operator()) OR tenant_id IN (SELECT openexclusa.admin_tenants()));
GRANT SELECT (id, tenant_id, version, data, derivation, action, restored_from, created_by, created_at)
    ON openexclusa.brand_versions TO openexclusa_app;

-- Darf die aktuelle Person die Ebene ändern? Installation: Betreiber;
-- Mandant: Admin des Mandanten.
CREATE FUNCTION openexclusa.brand_may_edit(p_tenant uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT CASE WHEN p_tenant IS NULL THEN openexclusa.is_platform_operator()
                ELSE p_tenant IN (SELECT openexclusa.admin_tenants()) END
$$;
REVOKE ALL ON FUNCTION openexclusa.brand_may_edit(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.brand_may_edit(uuid) TO openexclusa_app;

-- Speichern: neue Version, ältere als die letzten zehn fallen weg.
CREATE FUNCTION openexclusa.brand_save(p_tenant uuid, p_data jsonb, p_logo bytea, p_logo_dark bytea, p_dateien jsonb, p_derivation integer,
        p_action text, p_from integer) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
DECLARE
    v integer;
    k uuid := coalesce(p_tenant, '00000000-0000-0000-0000-000000000000'::uuid);
BEGIN
    IF NOT openexclusa.brand_may_edit(p_tenant) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF p_tenant IS NULL THEN
        PERFORM pg_advisory_xact_lock(hashtext('openexclusa.brand.installation'));
    ELSE
        PERFORM pg_advisory_xact_lock(hashtext('openexclusa.brand.' || p_tenant::text));
    END IF;
    SELECT coalesce(max(version), 0) + 1 INTO v FROM openexclusa.brand_versions
     WHERE coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = k;
    INSERT INTO openexclusa.brand_versions (tenant_id, version, data, logo, logo_dark, dateien, derivation, action, restored_from, created_by)
    VALUES (p_tenant, v, p_data, p_logo, p_logo_dark, coalesce(p_dateien, '{}'), p_derivation, p_action, p_from, openexclusa.current_user_id());
    DELETE FROM openexclusa.brand_versions
     WHERE coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = k AND version <= v - 10;
    PERFORM openexclusa.audit_write(p_tenant, 'erscheinungsbild.' || p_action,
        jsonb_build_object('version', v, 'von_version', p_from, 'ableitung', p_derivation,
                           'name', p_data->>'name', 'markenfarbe', p_data->>'markenfarbe',
                           'logo', p_data->'logo'->>'sha256', 'gesperrt', p_data->'gesperrt'));
    RETURN v;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.brand_save(uuid, jsonb, bytea, bytea, jsonb, integer, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.brand_save(uuid, jsonb, bytea, bytea, jsonb, integer, text, integer) TO openexclusa_app;

-- Eine ältere Version mit Logos (zum Zurückholen und für den Export).
CREATE FUNCTION openexclusa.brand_version(p_tenant uuid, p_version integer) RETURNS TABLE(version integer, data jsonb, logo bytea, logo_dark bytea, dateien jsonb)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT b.version, b.data, b.logo, b.logo_dark, b.dateien FROM openexclusa.brand_versions b
     WHERE openexclusa.brand_may_edit(p_tenant)
       AND coalesce(b.tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = coalesce(p_tenant, '00000000-0000-0000-0000-000000000000'::uuid)
       AND (p_version IS NULL OR b.version = p_version)
     ORDER BY b.version DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION openexclusa.brand_version(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.brand_version(uuid, integer) TO openexclusa_app;

CREATE FUNCTION openexclusa.brand_history(p_tenant uuid) RETURNS TABLE(version integer, action text, restored_from integer, by_name text, created_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT b.version, b.action, b.restored_from, coalesce(u.display_name, ''), b.created_at
      FROM openexclusa.brand_versions b LEFT JOIN openexclusa.users u ON u.id = b.created_by
     WHERE openexclusa.brand_may_edit(p_tenant)
       AND coalesce(b.tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = coalesce(p_tenant, '00000000-0000-0000-0000-000000000000'::uuid)
     ORDER BY b.version DESC LIMIT 10
$$;
REVOKE ALL ON FUNCTION openexclusa.brand_history(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.brand_history(uuid) TO openexclusa_app;

-- Kette für die Anzeige: Installation (Ebene 0), dann die Mandanten von der
-- Wurzel bis zum gefragten, je mit der neuesten Version. Ohne Mandant nur die
-- Installation (öffentlich: Anmeldeseite). Mit Mandant nur, wenn die Person
-- ihn sieht, oder für die Dienst-Rolle (Mails).
CREATE FUNCTION openexclusa.brand_chain(p_tenant uuid) RETURNS TABLE(level integer, origin text, data jsonb, logo bytea, logo_dark bytea, dateien jsonb)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    (SELECT 0, 'installation', b.data, b.logo, b.logo_dark, b.dateien
       FROM openexclusa.brand_versions b WHERE b.tenant_id IS NULL
      ORDER BY b.version DESC LIMIT 1)
    UNION ALL
    (SELECT 1000 - c.depth, c.ancestor::text, b.data, b.logo, b.logo_dark, b.dateien
       FROM openexclusa.tenant_closure c
       JOIN LATERAL (SELECT x.data, x.logo, x.logo_dark, x.dateien FROM openexclusa.brand_versions x WHERE x.tenant_id = c.ancestor
                      ORDER BY x.version DESC LIMIT 1) b ON true
      WHERE p_tenant IS NOT NULL AND c.descendant = p_tenant
        AND (p_tenant IN (SELECT openexclusa.visible_tenants()) OR pg_has_role(session_user, 'openexclusa_dienst', 'MEMBER')))
    ORDER BY 1
$$;
REVOKE ALL ON FUNCTION openexclusa.brand_chain(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.brand_chain(uuid) TO openexclusa_app, openexclusa_dienst;

-- Stempel der Kette (nur die Kennungen der jeweils neuesten Versionen): Der
-- Server hält das zusammengeführte Erscheinungsbild im Speicher und lädt die
-- Kette mit allen Dateien nur, wenn sich der Stempel ändert.
CREATE FUNCTION openexclusa.brand_stamp(p_tenant uuid) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT coalesce(string_agg(k.id::text, ',' ORDER BY k.lvl), '')
      FROM ((SELECT 0 AS lvl, b.id FROM openexclusa.brand_versions b WHERE b.tenant_id IS NULL
              ORDER BY b.version DESC LIMIT 1)
            UNION ALL
            (SELECT 1000 - c.depth, b.id
               FROM openexclusa.tenant_closure c
               JOIN LATERAL (SELECT x.id FROM openexclusa.brand_versions x WHERE x.tenant_id = c.ancestor
                              ORDER BY x.version DESC LIMIT 1) b ON true
              WHERE p_tenant IS NOT NULL AND c.descendant = p_tenant
                AND (p_tenant IN (SELECT openexclusa.visible_tenants()) OR pg_has_role(session_user, 'openexclusa_dienst', 'MEMBER')))) k
$$;
REVOKE ALL ON FUNCTION openexclusa.brand_stamp(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.brand_stamp(uuid) TO openexclusa_app, openexclusa_dienst;
