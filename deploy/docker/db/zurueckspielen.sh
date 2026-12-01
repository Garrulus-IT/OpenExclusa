#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Sicherung zurückspielen (im Datenbank-Container, als root):
#
#   docker compose stop openexclusa
#   docker compose exec db sh /werkzeug/zurueckspielen.sh                  # Liste
#   docker compose exec db sh /werkzeug/zurueckspielen.sh <datei>.dump
#   docker compose up -d
#
# Prüft die Prüfsumme, benennt die bisherige Datenbank um
# (openexclusa_vor_<Zeit>, bleibt bis zum Löschen von Hand), legt sie neu an
# und spielt die Sicherung ein. Liegt der Hauptschlüssel bei der Sicherung
# und weicht er ab, ersetzt er den bisherigen (der alte bleibt als
# schluessel.vor-<Zeit> im Volume „geheim“).
set -eu
Z=/sicherung
G=/geheim
if [ $# -eq 0 ]; then
	echo "Sicherungen in $Z (Name enthält Datum und Uhrzeit, UTC):"
	n=0
	for d in "$Z"/*.dump; do
		[ -f "$d" ] || continue
		echo "  $(basename "$d")"
		n=$((n + 1))
	done
	[ $n -gt 0 ] || echo "  keine"
	exit 0
fi
f=$(basename "$1")
case "$f" in *.dump) ;; *) echo "Bitte eine .dump-Datei angeben." >&2; exit 2 ;; esac
b=${f%.dump}
[ -f "$Z/$f" ] || { echo "$Z/$f fehlt." >&2; exit 1; }
if [ -f "$Z/$b.sha256" ]; then
	(cd "$Z" && sha256sum -c --quiet "$b.sha256") || { echo "Prüfsumme stimmt nicht, nichts geändert." >&2; exit 1; }
else
	echo "Hinweis: keine Prüfsummendatei, Inhalt ungeprüft." >&2
fi
p() { gosu postgres psql -X -q -At -v ON_ERROR_STOP=1 -d postgres "$@"; }
n=$(p -c "SELECT count(*) FROM pg_stat_activity WHERE datname = 'openexclusa' AND usename LIKE 'openexclusa%'")
if [ "$n" != 0 ]; then
	echo "OpenExclusa ist noch verbunden ($n Verbindungen). Erst: docker compose stop openexclusa" >&2
	exit 1
fi
zeit=$(date -u +%Y%m%d_%H%M%S)
p -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'openexclusa' AND pid <> pg_backend_pid()" >/dev/null
p -c "ALTER DATABASE openexclusa RENAME TO openexclusa_vor_$zeit"
p -c "CREATE DATABASE openexclusa OWNER openexclusa_owner ENCODING 'UTF8' TEMPLATE template0"
p -c "REVOKE ALL ON DATABASE openexclusa FROM PUBLIC"
p -c "GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service"
if ! gosu postgres pg_restore --exit-on-error -d openexclusa "$Z/$f"; then
	echo "Einspielen fehlgeschlagen. Die bisherige Datenbank liegt unverändert als openexclusa_vor_$zeit; zurück mit:" >&2
	echo "  ALTER DATABASE openexclusa RENAME TO openexclusa_fehler_$zeit; ALTER DATABASE openexclusa_vor_$zeit RENAME TO openexclusa;" >&2
	exit 1
fi
if [ -f "$Z/$b.schluessel" ] && ! cmp -s "$Z/$b.schluessel" "$G/app/schluessel"; then
	cp "$G/app/schluessel" "$G/app/schluessel.vor-$zeit"
	cat "$Z/$b.schluessel" >"$G/app/schluessel"
	cat "$Z/$b.schluessel" >"$G/db/schluessel"
	echo "Hauptschlüssel aus der Sicherung übernommen (der bisherige liegt als schluessel.vor-$zeit)."
elif [ ! -f "$Z/$b.schluessel" ]; then
	echo "Hinweis: Zu dieser Sicherung liegt kein Hauptschlüssel. Er muss zur Sicherung passen, sonst sind zweite Faktoren und Kennwörter der Anbindungen nicht lesbar." >&2
fi
echo "Zurückgespielt: $f. Die bisherige Datenbank liegt als openexclusa_vor_$zeit (löschen, wenn alles passt:"
echo "  docker compose exec db gosu postgres dropdb openexclusa_vor_$zeit). Jetzt: docker compose up -d"
