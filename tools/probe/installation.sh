#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Probe der Installation wie bei einem Kunden, ohne Internet, auf einem
# Debian 13 oder Ubuntu 24.04 mit PostgreSQL (chroot, Wegwerf-VM oder
# Container; das System wird verändert, nie auf einem echten Server laufen
# lassen). Ohne systemd: Der Dienst wird wie von der Unit gestartet.
#
#   A  Neuinstallation des neuen Pakets ohne Handarbeit: das Paket richtet
#      Rollen, Datenbank, pg_hba/pg_ident und Schema selbst ein und nennt den
#      Link zur Einrichtung; Server mit HTTPS durch OpenExclusa starten,
#      Fingerabdruck des vorläufigen Zertifikats vergleichen, Einrichtung über
#      die API abschließen, danach Abruf gegen die eigene Wurzel; installieren
#      ein zweites Mal ändert nichts. Paket-Prüfung (ohne Schlüssel abgelehnt,
#      mit Probe-Schlüssel ok, verändertes Paket abgelehnt)
#   B  altes Paket hinter einem Reverse Proxy installieren und einrichten wie
#      früher (docs/installation.md bis 0.9.0), Beispieldaten, sichern (pg_dump
#      und Schlüssel), Update auf das neue Paket: Migrationen laufen von
#      selbst, die Betriebsart bleibt; Daten vergleichen, Sicherung
#      zurückspielen, migrieren, Audit-Kette prüfen
#
# Erwartet:
#   $ALT_DEB   altes Paket, z. B. /root/alt/openexclusa_0.1.0_amd64.deb
#   $NEU_DEB   neues Paket; daneben SHA256SUMS und SHA256SUMS.sig
#   $PROBE_PUB öffentlicher Probe-Schlüssel (ed25519:…), passend zur Signatur
# Der Probe-Schlüssel entsteht nur für die Probe und ist nie der echte.
set -eu
export LC_ALL=C.UTF-8
export PORT="${PROBE_PORT:-8080}"   # anderer Port, falls 8080 belegt ist
export HPORT="${PROBE_HPORT:-8443}"
: "${ALT_DEB:?ALT_DEB fehlt}" "${NEU_DEB:?NEU_DEB fehlt}" "${PROBE_PUB:?PROBE_PUB fehlt}"
schritt() { echo; echo "=== $*"; }
pg() { runuser -u postgres -- psql -v ON_ERROR_STOP=1 -qAt "$@"; }
envdatei() { grep -v '^#' /etc/openexclusa/openexclusa.env | grep .; }
als_dienst() { envdatei | runuser -u svc_openexclusa -- xargs -d '\n' sh -c 'exec env "$@"' _ "$@"; }
dienst_start() {
  # Wie systemd: EnvironmentFile, eine Zuweisung je Zeile, ohne Anführungszeichen.
  envdatei | runuser -u svc_openexclusa -- xargs -d '\n' sh -c 'exec env "$@" /usr/bin/openexclusa starten' _ >/tmp/probe-server.log 2>&1 &
  i=0; until curl -sf http://127.0.0.1:$PORT/api/v1/gesund >/dev/null; do i=$((i+1)); [ $i -lt 60 ] || { tail -20 /tmp/probe-server.log; exit 1; }; sleep 0.5; done
}
# Mit HTTPS durch OpenExclusa: ohne systemd kein Socket auf 443, deshalb ein
# eigener Port (wie -adresse in docs/betrieb.md).
dienst_start_https() {
  envdatei | runuser -u svc_openexclusa -- xargs -d '\n' sh -c 'exec env "$@" /usr/bin/openexclusa starten -adresse 127.0.0.1:$HPORT' _ >/tmp/probe-server.log 2>&1 &
  i=0; until curl -skf https://127.0.0.1:$HPORT/api/v1/gesund >/dev/null; do i=$((i+1)); [ $i -lt 60 ] || { tail -20 /tmp/probe-server.log; exit 1; }; sleep 0.5; done
}
dienst_stop() { pkill -f "/usr/bin/openexclusa starten" 2>/dev/null || true; i=0; while pgrep -f "/usr/bin/openexclusa starten" >/dev/null; do i=$((i+1)); [ $i -lt 40 ] || break; sleep 0.25; done; }
eigentuemer() { (set -a; . /etc/openexclusa/eigentuemer.env; set +a; "$@"); }
datenbank() {
  pg <<'SQL'
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='openexclusa_app') THEN CREATE ROLE openexclusa_app NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='openexclusa_owner') THEN CREATE ROLE openexclusa_owner LOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='openexclusa_dienst') THEN CREATE ROLE openexclusa_dienst NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='openexclusa_server') THEN CREATE ROLE openexclusa_server LOGIN IN ROLE openexclusa_app; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='openexclusa_service') THEN CREATE ROLE openexclusa_service LOGIN IN ROLE openexclusa_dienst; END IF;
END $$;
SQL
  pg -c "CREATE DATABASE openexclusa OWNER openexclusa_owner"
  pg -c "REVOKE ALL ON DATABASE openexclusa FROM PUBLIC" -c "GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service"
}
aufraeumen() {
  dienst_stop
  dpkg --purge openexclusa >/dev/null 2>&1 || true
  pg -c "DROP DATABASE IF EXISTS openexclusa"
  rm -rf /etc/openexclusa /var/lib/openexclusa /tmp/probe-manipuliert
  userdel svc_openexclusa 2>/dev/null || true
}
# Zeilen für OpenExclusa aus pg_hba.conf und pg_ident.conf entfernen
# (wie ein frisches System; installieren legt sie selbst an).
pg_zeilen_weg() {
  sed -i '/openexclusa/d' "$PGDIR/pg_hba.conf" "$PGDIR/pg_ident.conf"
  rm -f "$PGDIR"/*.vor-openexclusa
  pg_ctlcluster "$V" main reload
}
# Zeilen von Hand wie in docs/installation.md bis 0.9.0, Schritt 2.
pg_zeilen_alt() {
  if ! grep -q '^openexclusa' "$PGDIR/pg_ident.conf"; then
    cat >> "$PGDIR/pg_ident.conf" <<'X'
openexclusa     svc_openexclusa     openexclusa_server
openexclusa     svc_openexclusa     openexclusa_service
openexclusa     root                openexclusa_owner
X
    sed -i '0,/^local/s//local   openexclusa     openexclusa_server,openexclusa_service,openexclusa_owner    peer map=openexclusa\n&/' "$PGDIR/pg_hba.conf"
    pg_ctlcluster "$V" main reload
  fi
}
# Zählt Mandanten, Konten, Anträge und Texte; muss nach Update und
# Zurückspielen gleich bleiben.
ZAEHLE="SELECT (SELECT count(*) FROM openexclusa.tenants)||'/'||(SELECT count(*) FROM openexclusa.users)||'/'||(SELECT count(*) FROM openexclusa.ad_antraege)||'/'||(SELECT count(*) FROM openexclusa.labels)"

PGDIR=$(ls -d /etc/postgresql/*/main | sort -V | tail -1)
V=$(basename "$(dirname "$PGDIR")")
aufraeumen
pg_zeilen_weg

schritt "A: Neuinstallation $(basename "$NEU_DEB") ohne Handarbeit"
dpkg -i "$NEU_DEB" >/tmp/probe-postinst.log 2>&1 || { cat /tmp/probe-postinst.log; exit 1; }
cat /tmp/probe-postinst.log
grep -q 'Einrichtung im Browser öffnen' /tmp/probe-postinst.log
stat -c '%a %U:%G %n' /etc/openexclusa /etc/openexclusa/schluessel /etc/openexclusa/openexclusa.env /etc/openexclusa/eigentuemer.env /var/lib/openexclusa
[ "$(stat -c '%a %U' /etc/openexclusa)" = "750 root" ]
[ "$(stat -c '%a %U' /etc/openexclusa/eigentuemer.env)" = "600 root" ]
[ "$(stat -c '%a %U' /etc/openexclusa/schluessel)" = "600 svc_openexclusa" ]
grep -q 'map=openexclusa' "$PGDIR/pg_hba.conf" && ls "$PGDIR"/pg_hba.conf.vor-openexclusa >/dev/null
[ "$(pg -d openexclusa -c 'SELECT openexclusa.setup_open()')" = t ]
schritt "A: zweites installieren ändert nichts"
cp "$PGDIR/pg_hba.conf" /tmp/probe-hba-vorher
openexclusa installieren -ohne-link | tee /tmp/probe-zweites.log
cmp "$PGDIR/pg_hba.conf" /tmp/probe-hba-vorher
grep -q 'schon passend' /tmp/probe-zweites.log
grep -q 'Datenbankschema aktuell' /tmp/probe-zweites.log

schritt "A: Server mit HTTPS durch OpenExclusa, Einrichtung"
dienst_start_https
curl -sk https://127.0.0.1:$HPORT/api/v1/gesund | grep -q '"einrichtung":true'
openexclusa einrichtungslink | tee /tmp/probe-link.log
token=$(sed -n 's|.*/einrichtung#||p' /tmp/probe-link.log | head -1)
fp=$(sed -n 's/^    \([0-9A-F][0-9A-F]:[0-9A-F:]*\)$/\1/p' /tmp/probe-link.log)
echo | openssl s_client -connect 127.0.0.1:$HPORT 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | grep -q "=$fp$"
echo "Fingerabdruck des vorläufigen Zertifikats stimmt: $fp"
jar=/tmp/probe-jar
rm -f "$jar"
api() { curl -sk -b "$jar" -c "$jar" -H 'Content-Type: application/json' -X "$1" "https://127.0.0.1:$HPORT$2" ${3:+-d "$3"}; }
api POST /api/v1/einrichtung/start "{\"token\":\"$token\"}" | grep -q '"adressen"'
api POST /api/v1/einrichtung/https '{"art":"eigene-ca","adressen":["127.0.0.1"]}' >/tmp/probe-https.json
grep -q '"wurzel_pem"' /tmp/probe-https.json
api POST /api/v1/einrichtung/fertig '{"mandant":"Beispiel GmbH","admin":{"name":"Alex Admin","email":"admin@example.com","passwort":"probe-passwort-lang-1"},"adressen":["127.0.0.1"]}' >/tmp/probe-fertig.json
grep -q '"adresse":"https://127.0.0.1"' /tmp/probe-fertig.json
python3 -c 'import json,sys; print(json.load(open("/tmp/probe-fertig.json"))["https"]["wurzel_pem"], end="")' >/tmp/probe-wurzel.pem
i=0; until curl -sf --cacert /tmp/probe-wurzel.pem https://127.0.0.1:$HPORT/api/v1/gesund 2>/dev/null | grep -q '"zustand":"ok"'; do i=$((i+1)); [ $i -lt 40 ] || { tail -20 /tmp/probe-server.log; exit 1; }; sleep 0.25; done
echo "Server antwortet mit dem Zertifikat der eigenen Wurzel"
curl -sf --cacert /tmp/probe-wurzel.pem https://127.0.0.1:$HPORT/openexclusa-wurzel.crt | cmp - /tmp/probe-wurzel.pem
curl -sf --cacert /tmp/probe-wurzel.pem https://127.0.0.1:$HPORT/anmelden | grep -q '<div id="app"'
[ "$(pg -d openexclusa -c 'SELECT openexclusa.setup_open()')" = f ]
openexclusa einrichtungslink | grep -q 'ist eingerichtet: https://127.0.0.1'
als_dienst /usr/bin/openexclusa pruefen -ohne-netz
dienst_stop

schritt "Paket-Prüfung"
if openexclusa paket-pruefen -paket "$NEU_DEB" -gleiche-version; then echo "FEHLER: mit eingebauten Schlüsseln angenommen, obwohl nur der Probe-Schlüssel signiert hat"; exit 1; fi
echo "ohne vertrauten Schlüssel abgelehnt (erwartet)"
openexclusa paket-pruefen -paket "$NEU_DEB" -schluessel "$PROBE_PUB" -gleiche-version
mkdir -p /tmp/probe-manipuliert
cp "$(dirname "$NEU_DEB")"/SHA256SUMS* "$NEU_DEB" /tmp/probe-manipuliert/
printf x >> "/tmp/probe-manipuliert/$(basename "$NEU_DEB")"
if openexclusa paket-pruefen -paket "/tmp/probe-manipuliert/$(basename "$NEU_DEB")" -schluessel "$PROBE_PUB" -gleiche-version; then echo "FEHLER: verändertes Paket angenommen"; exit 1; fi
echo "verändertes Paket abgelehnt (erwartet)"

schritt "Aufräumen für B"
aufraeumen

schritt "B: $(basename "$ALT_DEB") installieren, einrichten wie früher, Beispieldaten"
pg_zeilen_alt
dpkg -i "$ALT_DEB" >/dev/null
datenbank
sed -i -e "s|^#\\?OPENEXCLUSA_BASIS_URL=.*|OPENEXCLUSA_BASIS_URL=http://localhost:$PORT|" -e "s|^#\\?OPENEXCLUSA_ADRESSE=.*|OPENEXCLUSA_ADRESSE=127.0.0.1:$PORT|" /etc/openexclusa/openexclusa.env
eigentuemer openexclusa migrieren
echo "probe-passwort-lang-1" | eigentuemer openexclusa einrichten -mandant "Beispiel GmbH" -email admin@example.com -name "Alex Admin"
eigentuemer openexclusa betreiber -email admin@example.com
# Beispieldaten direkt in der Datenbank (Superuser, nur für die Probe).
pg -d openexclusa <<'SQL'
DO $$
DECLARE t uuid; u uuid; i int;
BEGIN
  SELECT id INTO t FROM openexclusa.tenants ORDER BY created_at LIMIT 1;
  SELECT id INTO u FROM openexclusa.users ORDER BY created_at LIMIT 1;
  INSERT INTO openexclusa.labels (tenant_id, key, lang, one) VALUES (t, 'text.fusszeile', 'de', 'Probe-Fußzeile');
  FOR i IN 1..25 LOOP
    INSERT INTO openexclusa.ad_antraege (tenant_id, art, daten, erstellt_von)
    VALUES (t, 'eintritt', jsonb_build_object('vorname', 'Probe', 'nachname', 'Nr' || i), u);
  END LOOP;
END $$;
SQL
dienst_start
openexclusa version
VORHER=$(pg -d openexclusa -c "$ZAEHLE")
echo "Mandanten/Konten/Anträge/Texte: $VORHER"
[ "$(echo "$VORHER" | cut -d/ -f3)" = 25 ]

schritt "Sichern wie in docs/installation.md, Schritt 7"
eigentuemer sh -c 'pg_dump -d "$OPENEXCLUSA_DB_EIGENTUEMER" -Fc -f /tmp/probe-sicherung.dump'
cp /etc/openexclusa/schluessel /tmp/probe-schluessel
ls -l /tmp/probe-sicherung.dump

schritt "Update $(basename "$ALT_DEB") -> $(basename "$NEU_DEB"): Migrationen von selbst, Betriebsart bleibt"
dienst_stop
cp "$PGDIR/pg_hba.conf" /tmp/probe-hba-vorher
dpkg -i "$NEU_DEB" >/tmp/probe-update.log 2>&1 || { cat /tmp/probe-update.log; exit 1; }
cat /tmp/probe-update.log
openexclusa version
grep -q 'Migration(en) angewendet' /tmp/probe-update.log
grep -q 'OpenExclusa ist eingerichtet' /tmp/probe-update.log
cmp "$PGDIR/pg_hba.conf" /tmp/probe-hba-vorher
dienst_start
NACHHER=$(pg -d openexclusa -c "$ZAEHLE")
echo "nach Update: $NACHHER"; [ "$VORHER" = "$NACHHER" ]
cmp /etc/openexclusa/schluessel /tmp/probe-schluessel
grep -q "OPENEXCLUSA_BASIS_URL=http://localhost:$PORT" /etc/openexclusa/openexclusa.env
dienst_stop

schritt "Zurückspielen (docs/betrieb.md, Abschnitt Sichern und Zurückspielen), danach migrieren"
pg -c "DROP DATABASE openexclusa"
datenbank
eigentuemer sh -c 'pg_restore -d "$OPENEXCLUSA_DB_EIGENTUEMER" --exit-on-error /tmp/probe-sicherung.dump'
eigentuemer openexclusa migrieren
dienst_start
ZURUECK=$(pg -d openexclusa -c "$ZAEHLE")
echo "nach Zurückspielen: $ZURUECK"; [ "$VORHER" = "$ZURUECK" ]
eigentuemer openexclusa audit-pruefen
dienst_stop
echo; echo "PROBE OK"
