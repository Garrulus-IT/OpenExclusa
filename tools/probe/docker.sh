#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Probe des Betriebs mit Docker (deploy/docker/compose.yaml), so wie ihn ein
# Betreiber erlebt, ohne Internet:
#
#   A  Abbild laden, `docker compose up -d --pull never`, Einmal-Link aus dem
#      Log, Fingerabdruck des vorläufigen Zertifikats, Einrichtung über die
#      Schnittstelle der Einrichtungsseite (wie im Browser), danach HTTPS mit
#      der eigenen Wurzel auf dem Port des Docker-Hosts.
#   B  Geheimnisse: Rechte 0400, nichts in compose.yaml, Datenbank nicht
#      veröffentlicht, Programm-Container ohne root und mit schreibgeschützter
#      Wurzel.
#   C  Sicherung: Auftrag wie „Jetzt sichern“, Dateien, Prüfsumme, Schlüssel.
#   D  Zurückspielen: Daten ändern, Sicherung einspielen, alter Stand ist da.
#   E  Update: Abbild mit einer zusätzlichen Migration (in einer Kopie des
#      Repositorys gebaut), Version in compose.yaml tauschen, `up -d`: vorher
#      automatische Sicherung, dann Migration, Daten bleiben.
#
# Aufruf (als root oder mit Docker-Rechten, im Repository):
#   sh tools/probe/docker.sh dist/openexclusa_<ver>_amd64.oci.tar
# Umgebung: PROBE_PG_ABBILD (Vorgabe: das aus compose.yaml), PROBE_PORT (18443).
set -eu
abbild=${1:?Pfad zum .oci.tar fehlt}
repo=$(pwd)
ver=$(cat VERSION)
port=${PROBE_PORT:-18443}
ordner=$(mktemp -d)
schritt() { printf '\n=== %s\n' "$*"; }
dc() { (cd "$ordner" && docker compose "$@"); }
aufraeumen() { dc down -v >/dev/null 2>&1 || true; rm -rf "$ordner"; }
trap aufraeumen EXIT

schritt "A: Abbild laden, Ordner mit compose.yaml, Start ohne Internet"
docker load -i "$abbild" | tail -1
cp deploy/docker/compose.yaml "$ordner/"
if [ -n "${PROBE_PG_ABBILD:-}" ]; then
	printf 'services:\n  db:\n    image: %s\n' "$PROBE_PG_ABBILD" >"$ordner/compose.override.yaml"
fi
export OPENEXCLUSA_PORT=$port OPENEXCLUSA_PROXY_PORT=127.0.0.1:$((port + 1)) OPENEXCLUSA_NAMEN=127.0.0.1
dc up -d --pull never
i=0
until dc logs openexclusa 2>/dev/null | grep -q '/einrichtung#'; do
	i=$((i + 1)); [ $i -lt 90 ] || { dc logs; exit 1; }; sleep 1
done
dc logs openexclusa >"$ordner/link.log"
token=$(sed -n 's|.*/einrichtung#||p' "$ordner/link.log" | head -1)
fp=$(sed -n 's/^.*    \([0-9A-F][0-9A-F]:[0-9A-F:]*\)$/\1/p' "$ordner/link.log" | head -1)
grep -q "https://127.0.0.1:$port/einrichtung#" "$ordner/link.log"
i=0
until echo | openssl s_client -connect 127.0.0.1:$port 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | grep -q "=$fp$"; do
	i=$((i + 1)); [ $i -lt 30 ] || { echo "Fingerabdruck passt nicht"; exit 1; }; sleep 1
done
echo "Fingerabdruck des vorläufigen Zertifikats stimmt: $fp"
jar=$ordner/jar
api() { curl -sk -b "$jar" -c "$jar" -H 'Content-Type: application/json' -X "$1" "https://127.0.0.1:$port$2" ${3:+-d "$3"}; }
api POST /api/v1/einrichtung/start "{\"token\":\"$token\"}" | grep -q '"adressen"'
api POST /api/v1/einrichtung/https '{"art":"eigene-ca","adressen":["127.0.0.1"]}' >"$ordner/https.json"
grep -q '"wurzel_pem"' "$ordner/https.json"
api POST /api/v1/einrichtung/fertig '{"mandant":"Beispiel GmbH","admin":{"name":"Alex Admin","email":"admin@example.com","passwort":"probe-passwort-lang-1"},"adressen":["127.0.0.1"]}' >"$ordner/fertig.json"
grep -q "\"adresse\":\"https://127.0.0.1:$port\"" "$ordner/fertig.json" || { cat "$ordner/fertig.json"; exit 1; }
python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["https"]["wurzel_pem"], end="")' "$ordner/fertig.json" >"$ordner/wurzel.pem"
gesund() { curl -sf --cacert "$ordner/wurzel.pem" "https://127.0.0.1:$port/api/v1/gesund" 2>/dev/null | grep -q '"zustand":"ok"'; }
i=0
until gesund; do i=$((i + 1)); [ $i -lt 60 ] || { dc logs openexclusa | tail -20; exit 1; }; sleep 0.5; done
echo "OpenExclusa antwortet mit dem Zertifikat der eigenen Wurzel auf Port $port"
curl -sf --cacert "$ordner/wurzel.pem" "https://127.0.0.1:$port/anmelden" | grep -q '<div id="app"'

schritt "B: Geheimnisse und Härtung"
dc exec -T db sh -c 'stat -c "%a %u %n" /geheim/db/* /geheim/app/*' | tee "$ordner/rechte"
if grep -v '^400 ' "$ordner/rechte"; then echo "Rechte nicht 0400"; exit 1; fi
grep -q " 65532 /geheim/app/schluessel" "$ordner/rechte"
for n in superuser eigentuemer server dienst schluessel; do
	wert=$(dc exec -T db cat "/geheim/db/$n")
	if grep -qF "$wert" "$ordner"/compose*.yaml; then echo "Geheimnis $n steht in compose.yaml"; exit 1; fi
done
if grep -q 'POSTGRES_PASSWORD:' "$ordner/compose.yaml"; then echo "Passwort als Umgebungsvariable"; exit 1; fi
[ "$(docker inspect -f '{{len .HostConfig.PortBindings}}' "$(dc ps -q db)")" = 0 ] || { echo "Datenbank nach außen veröffentlicht"; exit 1; }
cid=$(dc ps -q openexclusa)
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.Config.User}} {{.HostConfig.CapDrop}}' "$cid")" = "true 65532:65532 [ALL]" ]
echo "Programm-Container: schreibgeschützt, Konto 65532, ohne Capabilities"
psql_db() { dc exec -T db gosu postgres psql -X -q -At -v ON_ERROR_STOP=1 -d openexclusa "$@"; }
[ "$(psql_db -c "SELECT count(*) FROM openexclusa.tenants")" = 1 ]

schritt "C: Sicherung wie Jetzt sichern"
psql_db -c "INSERT INTO openexclusa.labels (tenant_id, key, lang, one) SELECT id, 'text.fusszeile', 'de', 'Stand vor der Sicherung' FROM openexclusa.tenants"
id=$(psql_db -c "INSERT INTO openexclusa.container_sicherung_lauf (art) VALUES ('hand') RETURNING id")
warte_lauf() {
	i=0
	until [ "$(psql_db -c "SELECT status FROM openexclusa.container_sicherung_lauf WHERE id = $1")" = fertig ]; do
		i=$((i + 1)); [ $i -lt 60 ] || { psql_db -c "SELECT * FROM openexclusa.container_sicherung_lauf"; dc logs db | tail; exit 1; }; sleep 1
	done
}
warte_lauf "$id"
datei=$(psql_db -c "SELECT datei FROM openexclusa.container_sicherung_lauf WHERE id = $id")
dc exec -T db sh -c "cd /sicherung && ls -l && sha256sum -c ${datei%.dump}.sha256 && test -f ${datei%.dump}.schluessel"
dc exec -T db sh -c "cmp /sicherung/${datei%.dump}.schluessel /geheim/db/schluessel"
echo "Sicherung $datei mit Prüfsumme und Schlüssel"
[ "$(psql_db -c "SELECT lebenszeichen > now() - interval '1 minute' FROM openexclusa.container_sicherung")" = t ]

schritt "D: Zurückspielen"
psql_db -c "UPDATE openexclusa.labels SET one = 'Stand nach der Sicherung' WHERE key = 'text.fusszeile'"
dc stop openexclusa
if dc exec -T db sh /werkzeug/zurueckspielen.sh nicht-da.dump; then echo "fehlende Datei angenommen"; exit 1; fi
dc exec -T db sh /werkzeug/zurueckspielen.sh "$datei"
dc up -d --pull never
[ "$(psql_db -c "SELECT one FROM openexclusa.labels WHERE key = 'text.fusszeile'")" = "Stand vor der Sicherung" ]
i=0
until gesund; do i=$((i + 1)); [ $i -lt 60 ] || { dc logs openexclusa | tail -20; exit 1; }; sleep 0.5; done
echo "Alter Stand zurück, OpenExclusa läuft wieder"

schritt "E: Update mit neuer Migration, vorher Sicherung von selbst"
kopie=$(mktemp -d)
git -C "$repo" ls-files -z --cached --others --exclude-standard | (cd "$repo" && xargs -0 cp --parents -t "$kopie")
cp -r "$repo/internal/webui/dist" "$kopie/internal/webui/" 2>/dev/null || true
n=$(ls "$kopie/internal/db/migrations" | sed -n 's/^\([0-9]*\)_.*/\1/p' | sort -n | tail -1)
neu=$(printf "%04d" "$(expr "$n" + 1)")
printf -- '-- Nur für die Probe.\nCREATE TABLE openexclusa.probe_update (x integer);\n' >"$kopie/internal/db/migrations/${neu}_probe_update.sql"
(cd "$kopie" && go run ./tools/build -ohne-web -ziele linux/amd64 -version "$ver-probe" -out "$kopie/dist" >/dev/null)
docker load -i "$kopie/dist/openexclusa_${ver}-probe_amd64.oci.tar" | tail -1
rm -rf "$kopie"
sed -i "s|localhost/openexclusa:$ver|localhost/openexclusa:$ver-probe|" "$ordner/compose.yaml"
vorher=$(psql_db -c "SELECT count(*) FROM openexclusa.container_sicherung_lauf WHERE art = 'vor-update'")
dc up -d --pull never
i=0
until [ "$(psql_db -c "SELECT to_regclass('openexclusa.probe_update') IS NOT NULL")" = t ]; do
	i=$((i + 1)); [ $i -lt 120 ] || { dc logs openexclusa | tail -20; exit 1; }; sleep 1
done
[ "$(psql_db -c "SELECT count(*) FROM openexclusa.container_sicherung_lauf WHERE art = 'vor-update' AND status = 'fertig'")" -gt "$vorher" ]
psql_db -c "SELECT art, status, datei, von_version, nach_version FROM openexclusa.container_sicherung_lauf WHERE art = 'vor-update'"
[ "$(psql_db -c "SELECT one FROM openexclusa.labels WHERE key = 'text.fusszeile'")" = "Stand vor der Sicherung" ]
i=0
until gesund; do i=$((i + 1)); [ $i -lt 60 ] || { dc logs openexclusa | tail -20; exit 1; }; sleep 0.5; done
echo "Update: Sicherung vor dem Update, Migration $neu eingespielt, Daten unverändert"

printf '\nAlle Schritte der Docker-Probe bestanden.\n'
