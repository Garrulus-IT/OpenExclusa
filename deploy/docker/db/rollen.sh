#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Rollen und Datenbank von OpenExclusa, beim ersten Start des
# Datenbank-Containers (nur solange das Datenverzeichnis leer ist). Rollen
# wie unter systemd: Eigentümer (Schema, Migrationen), Server (Sitzungen, mit
# Row-Level Security) und Dienst (Anmeldung, Hintergrund). scram-sha-256.
set -eu
psql -v ON_ERROR_STOP=1 --username postgres -d postgres \
	-v eig="$(cat /geheim/db/eigentuemer)" -v srv="$(cat /geheim/db/server)" -v dst="$(cat /geheim/db/dienst)" <<'SQL'
SET password_encryption = 'scram-sha-256';
CREATE ROLE openexclusa_app NOLOGIN;
CREATE ROLE openexclusa_dienst NOLOGIN;
CREATE ROLE openexclusa_owner LOGIN PASSWORD :'eig';
CREATE ROLE openexclusa_server LOGIN PASSWORD :'srv' IN ROLE openexclusa_app;
CREATE ROLE openexclusa_service LOGIN PASSWORD :'dst' IN ROLE openexclusa_dienst;
CREATE DATABASE openexclusa OWNER openexclusa_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE openexclusa FROM PUBLIC;
GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service;
SQL
