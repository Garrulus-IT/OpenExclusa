#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Start des Datenbank-Containers von OpenExclusa (läuft als root, unter tini).
#
#  1. Beim ersten Start Passwörter (40 Zeichen) und den Hauptschlüssel
#     (32 Byte, Base64) zufällig erzeugen. Sie liegen nur im Volume „geheim“:
#     /geheim/db  für PostgreSQL (Rechte 0400, Konto postgres),
#     /geheim/app für OpenExclusa (Rechte 0400, Konto 65532).
#     Nichts davon steht in compose.yaml oder in einer .env-Datei.
#  2. PostgreSQL über den Einstieg des Abbilds starten (Superuser-Passwort aus
#     der Datei, Rollen beim ersten Start aus /docker-entrypoint-initdb.d).
#  3. Daneben die Sicherungsschleife als Konto postgres (sicherung.sh).
set -eu
G=/geheim
umask 077
mkdir -p "$G/db" "$G/app" /sicherung
neu() {
	[ -s "$1" ] || { tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40 >"$1.neu" && mv "$1.neu" "$1"; }
}
for n in superuser eigentuemer server dienst; do neu "$G/db/$n"; done
if [ ! -s "$G/app/schluessel" ]; then
	head -c 32 /dev/urandom | base64 >"$G/app/schluessel.neu" && mv "$G/app/schluessel.neu" "$G/app/schluessel"
	echo "Hauptschlüssel neu erzeugt. Er liegt im Volume 'geheim'; die Sicherung nimmt ihn mit (abschaltbar im Browser)."
fi
for n in eigentuemer server dienst; do cat "$G/db/$n" >"$G/app/$n"; done
cat "$G/app/schluessel" >"$G/db/schluessel"
PGU=$(id -u postgres)
PGG=$(id -g postgres)
chown -R "$PGU:$PGG" "$G/db" /sicherung
chown -R 65532:65532 "$G/app"
chmod 0400 "$G"/db/* "$G"/app/*
chmod 0500 "$G/db" "$G/app"
chmod 0711 "$G"
chmod 0700 /sicherung
export POSTGRES_PASSWORD_FILE="$G/db/superuser"

docker-entrypoint.sh postgres "$@" &
PG=$!
trap 'kill -INT "$PG" 2>/dev/null' TERM INT
gosu postgres sh /werkzeug/sicherung.sh &
SL=$!
while :; do
	st=0
	wait "$PG" || st=$?
	kill -0 "$PG" 2>/dev/null || break
done
kill "$SL" 2>/dev/null || true
exit "$st"
