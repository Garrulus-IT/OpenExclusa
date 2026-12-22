-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Verbund: Vorschläge des Einrichters (Umschalter). Sie kommen wie
-- jede Antwort verschlüsselt an; ein Admin sieht sie, bestätigt mit frischem
-- Code, und eingerichtet wird mit seinen Rechten.

-- Abschließen, was dieselbe Person gerade bestätigt hat. p_ref: was entstand.
CREATE FUNCTION openexclusa.verbund_finish(p_id text, p_ref uuid, p_settings jsonb) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
DECLARE
    v openexclusa.verbund;
BEGIN
    v := openexclusa.verbund_lock(p_id);
    IF v.role <> 'antragsteller' OR v.kind NOT IN ('verzeichnis', 'umschalter') OR v.state <> 'bestaetigt' OR v.answer IS NULL
       OR v.decided_by IS DISTINCT FROM openexclusa.current_user_id() THEN
        RAISE EXCEPTION 'Diese Verbindung ist nicht bestätigt.' USING ERRCODE = '23514';
    END IF;
    IF v.tenant_id NOT IN (SELECT openexclusa.admin_tenants()) THEN
        RAISE EXCEPTION 'keine Berechtigung' USING ERRCODE = '42501';
    END IF;
    IF v.expires_at <= now() THEN
        RAISE EXCEPTION 'Der Antrag ist abgelaufen.' USING ERRCODE = '23514';
    END IF;
    -- Ein neuer Umschalter löst den alten dieses Mandanten ab.
    IF v.kind = 'umschalter' THEN
        UPDATE openexclusa.verbund SET state = 'getrennt', settings = '{}'
         WHERE kind = 'umschalter' AND role = 'antragsteller' AND tenant_id = v.tenant_id AND state = 'verbunden';
    END IF;
    UPDATE openexclusa.verbund SET state = 'verbunden', private_enc = NULL, answer = NULL, ref = p_ref, settings = p_settings WHERE id = p_id;
    PERFORM openexclusa.audit_write(v.tenant_id, 'verbund.verbunden', jsonb_build_object('id', p_id, 'art', v.kind, 'programm', v.product, 'adresse', v.url));
END
$$;

-- Einrichten gescheitert: wieder offen, sonst wäre der Vorschlag verloren.
CREATE FUNCTION openexclusa.verbund_reopen(p_id text) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
BEGIN
    PERFORM openexclusa.verbund_lock(p_id);
    UPDATE openexclusa.verbund SET state = 'vorschlag', decided_at = NULL, decided_by = NULL
     WHERE id = p_id AND role = 'antragsteller' AND kind IN ('verzeichnis', 'umschalter') AND state = 'bestaetigt'
       AND decided_by = openexclusa.current_user_id();
END
$$;

-- Umschalter für die angemeldete Person: der nächste oberhalb ihres Mandanten.
CREATE FUNCTION openexclusa.verbund_links() RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, openexclusa AS $$
    SELECT coalesce((
        SELECT v.settings->'verweise' FROM openexclusa.users u
          JOIN openexclusa.tenant_closure c ON c.descendant = u.tenant_id
          JOIN openexclusa.verbund v ON v.tenant_id = c.ancestor
         WHERE u.id = openexclusa.current_user_id() AND v.kind = 'umschalter' AND v.role = 'antragsteller' AND v.state = 'verbunden'
         ORDER BY c.depth LIMIT 1), '[]'::jsonb)
$$;

REVOKE ALL ON FUNCTION openexclusa.verbund_finish(text, uuid, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_reopen(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION openexclusa.verbund_links() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_finish(text, uuid, jsonb) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_reopen(text) TO openexclusa_app;
GRANT EXECUTE ON FUNCTION openexclusa.verbund_links() TO openexclusa_app;
