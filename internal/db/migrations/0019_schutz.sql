-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Schutz (0.11.0): Gruppen, die in OpenExclusa eine Rolle vergeben, sind für
-- die Kontenverwaltung tabu, in jeder Anbindung und für jeden Mandanten.

-- Alle Gruppen aus den Zuordnungen Gruppe → Rolle der LDAP-Anbindungen, auch
-- der abgeschalteten (eine Anbindung kann wieder eingeschaltet werden). Alle,
-- nicht nur die des eigenen Mandanten: Mehrere Mandanten können dasselbe
-- Verzeichnis anbinden.
CREATE FUNCTION openexclusa.ad_rollengruppen() RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'openexclusa'
    AS $$
    SELECT DISTINCT g.group_dn
      FROM openexclusa.directory_groups g
      JOIN openexclusa.directories d ON d.id = g.directory_id
     WHERE d.kind = 'ldap'
$$;
REVOKE ALL ON FUNCTION openexclusa.ad_rollengruppen() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION openexclusa.ad_rollengruppen() TO openexclusa_dienst;
