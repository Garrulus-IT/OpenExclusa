-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Verlauf eines AD-Kontos aus dem Audit-Log, auch für Verwalter und Leser
-- (das Audit-Log selbst lesen nur Admins). Nur Einträge „ad.konto.*“ des
-- Mandanten zu genau dieser objectGUID, ohne Kennwörter (die stehen nie
-- darin).

CREATE FUNCTION openexclusa.ad_verlauf(p_tenant uuid, p_konto text)
    RETURNS TABLE(zeit timestamp with time zone, aktion text, wer text, details jsonb)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF openexclusa.ad_rolle(p_tenant) IS NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
        SELECT a.at, a.action, coalesce(u.display_name, ''), a.details - 'konto'
          FROM openexclusa.audit_log a
          LEFT JOIN openexclusa.users u ON u.id = a.actor_user_id
         WHERE a.tenant_id = p_tenant AND a.action LIKE 'ad.konto.%' AND a.details->>'id' = p_konto
         ORDER BY a.id DESC
         LIMIT 100;
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_verlauf(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_verlauf(uuid, text) TO openexclusa_app;

-- Export der Kontenliste: auch Leser dürfen exportieren, der Export steht im
-- Audit-Log (wer, wie viele Konten).
CREATE FUNCTION openexclusa.ad_protokoll_lesen(p_tenant uuid, p_anzahl integer) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
BEGIN
    IF openexclusa.ad_rolle(p_tenant) IS NULL THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    PERFORM openexclusa.audit_write(p_tenant, 'ad.konten.export', jsonb_build_object('anzahl', p_anzahl));
END
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_protokoll_lesen(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_protokoll_lesen(uuid, integer) TO openexclusa_app;
