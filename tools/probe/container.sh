#!/bin/sh
# Probe des Container-Abbilds: laden, Datenbank einrichten, mit dem Abbild
# migrieren und einrichten, als Nicht-root starten, Gesundheit abfragen,
# Schreibschutz der Wurzel prüfen. Braucht Docker oder Podman und eine
# PostgreSQL-Verbindung als Superuser (nur Testdaten). Läuft als root, weil
# die Schlüsseldatei dem Konto 65532 gehören muss.
#
# Aufruf: OPENEXCLUSA_PROBE_PSQL="host=127.0.0.1 port=5432 user=postgres" \
#         sh tools/probe/container.sh dist/openexclusa_0.9.0_amd64.oci.tar
set -eu
abbild_datei=${1:?Pfad zum .oci.tar fehlt}
psqlc=${OPENEXCLUSA_PROBE_PSQL:?OPENEXCLUSA_PROBE_PSQL fehlt}
ct=${CONTAINER:-docker}
host=$(printf '%s' "$psqlc" | sed -n 's/.*host=\([^ ]*\).*/\1/p')
port=$(printf '%s' "$psqlc" | sed -n 's/.*port=\([^ ]*\).*/\1/p')
tmp=$(mktemp -d)
name=openexclusa-probe-$$
trap 'chmod -R u+w "$tmp" 2>/dev/null; $ct rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

ref=$($ct load -i "$abbild_datei" | sed -n 's/^Loaded image: //p' | tail -1)
[ -n "$ref" ] || { echo "Abbild nicht geladen" >&2; exit 1; }
echo "Abbild: $ref"

psql "$psqlc" -v ON_ERROR_STOP=1 -q <<'SQL'
DROP DATABASE IF EXISTS openexclusa_probe;
DROP ROLE IF EXISTS probe_owner;
DROP ROLE IF EXISTS probe_server;
DROP ROLE IF EXISTS probe_service;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_app') THEN CREATE ROLE openexclusa_app NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_dienst') THEN CREATE ROLE openexclusa_dienst NOLOGIN; END IF;
END $$;
CREATE ROLE probe_owner LOGIN PASSWORD 'nur-fuer-proben';
CREATE ROLE probe_server LOGIN PASSWORD 'nur-fuer-proben' IN ROLE openexclusa_app;
CREATE ROLE probe_service LOGIN PASSWORD 'nur-fuer-proben' IN ROLE openexclusa_dienst;
CREATE DATABASE openexclusa_probe OWNER probe_owner;
REVOKE ALL ON DATABASE openexclusa_probe FROM PUBLIC;
GRANT CONNECT ON DATABASE openexclusa_probe TO probe_server, probe_service;
SQL

verb() { printf 'host=%s port=%s user=%s password=nur-fuer-proben dbname=openexclusa_probe sslmode=disable' "$host" "$port" "$1"; }
lauf() { $ct run --rm --network host --read-only -e OPENEXCLUSA_DB_EIGENTUEMER="$(verb probe_owner)" "$ref" "$@"; }

lauf migrieren
echo "probe-passwort-nur-fuer-proben" | $ct run --rm -i --network host --read-only \
  -e OPENEXCLUSA_DB_EIGENTUEMER="$(verb probe_owner)" "$ref" \
  einrichten -mandant "Beispiel GmbH" -email admin@example.com -name "Alex Admin"
lauf schluessel > "$tmp/schluessel"
# Der Dienst im Abbild läuft als 65532 und verlangt Rechte 0600 oder 0400.
chown 65532:65532 "$tmp/schluessel"
chmod 400 "$tmp/schluessel"

$ct run -d --name "$name" --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$tmp/schluessel:/etc/openexclusa/schluessel:ro" \
  -e OPENEXCLUSA_DB="$(verb probe_server)" -e OPENEXCLUSA_DB_DIENST="$(verb probe_service)" \
  -e OPENEXCLUSA_BASIS_URL=http://localhost:18090 -e OPENEXCLUSA_ADRESSE=127.0.0.1:18090 \
  "$ref" starten >/dev/null

i=0
until curl -fsS http://127.0.0.1:18090/api/v1/gesund >"$tmp/gesund" 2>/dev/null; do
  i=$((i + 1))
  [ $i -lt 30 ] || { $ct logs "$name" >&2; echo "Server antwortet nicht" >&2; exit 1; }
  sleep 1
done
echo "Gesundheit: $(cat "$tmp/gesund")"
nutzer=$($ct inspect "$name" --format '{{.Config.User}}')
[ "$nutzer" = "65532:65532" ] || { echo "läuft nicht als 65532 ($nutzer)" >&2; exit 1; }
curl -fsS -o /dev/null http://127.0.0.1:18090/ || { echo "Oberfläche fehlt" >&2; exit 1; }
echo "ok: Abbild startet als Nicht-root mit schreibgeschützter Wurzel und ohne Rechte."
