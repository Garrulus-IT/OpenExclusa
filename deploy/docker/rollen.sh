#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Legt beim ersten Start der Datenbank die Rollen und die Datenbank von
# OpenExclusa an (läuft nur, solange das Datenverzeichnis leer ist).
set -eu
psql -v ON_ERROR_STOP=1 --username postgres \
  -v eig="$OE_EIGENTUEMER_PASSWORT" -v srv="$OE_SERVER_PASSWORT" -v dst="$OE_DIENST_PASSWORT" <<'SQL'
CREATE ROLE openexclusa_app NOLOGIN;
CREATE ROLE openexclusa_dienst NOLOGIN;
CREATE ROLE openexclusa_owner LOGIN PASSWORD :'eig';
CREATE ROLE openexclusa_server LOGIN PASSWORD :'srv' IN ROLE openexclusa_app;
CREATE ROLE openexclusa_service LOGIN PASSWORD :'dst' IN ROLE openexclusa_dienst;
CREATE DATABASE openexclusa OWNER openexclusa_owner;
REVOKE ALL ON DATABASE openexclusa FROM PUBLIC;
GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service;
SQL
