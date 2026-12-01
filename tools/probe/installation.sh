#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Probe der Installation wie bei einem Kunden, ohne Internet, auf einem
# Debian 13 oder Ubuntu 24.04 mit PostgreSQL (chroot, Wegwerf-VM oder
# Container; das System wird verändert, nie auf einem echten Server laufen
# lassen). Ohne systemd: Der Dienst wird wie von der Unit gestartet.
#
#   A  Neuinstallation des neuen Pakets nach docs/installation.md, Prüfung,
#      Start, Paket-Prüfung (ohne Schlüssel abgelehnt, mit Probe-Schlüssel ok,
#      verändertes Paket abgelehnt)
#   B  altes Paket installieren und einrichten, Beispieldaten, sichern
#      (pg_dump und Schlüssel), Update auf das neue Paket, migrieren, Daten
#      vergleichen, Sicherung zurückspielen, migrieren, Audit-Kette prüfen
#
# Erwartet:
#   $ALT_DEB   altes Paket, z. B. /root/alt/openexclusa_0.1.0_amd64.deb
#   $NEU_DEB   neues Paket; daneben SHA256SUMS und SHA256SUMS.sig
#   $PROBE_PUB öffentlicher Probe-Schlüssel (ed25519:…), passend zur Signatur
# Der Probe-Schlüssel entsteht nur für die Probe und ist nie der echte.
set -eu
export LC_ALL=C.UTF-8
PORT="${PROBE_PORT:-8080}"   # anderer Port, falls 8080 belegt ist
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
# Zählt Mandanten, Konten, Anträge und Texte; muss nach Update und
# Zurückspielen gleich bleiben.
ZAEHLE="SELECT (SELECT count(*) FROM openexclusa.tenants)||'/'||(SELECT count(*) FROM openexclusa.users)||'/'||(SELECT count(*) FROM openexclusa.ad_antraege)||'/'||(SELECT count(*) FROM openexclusa.labels)"

schritt "PostgreSQL: Zuordnung wie in docs/installation.md, Schritt 2"
PGDIR=$(ls -d /etc/postgresql/*/main | sort -V | tail -1)
V=$(basename "$(dirname "$PGDIR")")
if ! grep -q '^openexclusa' "$PGDIR/pg_ident.conf"; then
  cat >> "$PGDIR/pg_ident.conf" <<'X'
openexclusa     svc_openexclusa     openexclusa_server
openexclusa     svc_openexclusa     openexclusa_service
openexclusa     root                openexclusa_owner
X
  sed -i '0,/^local/s//local   openexclusa     openexclusa_server,openexclusa_service,openexclusa_owner    peer map=openexclusa\n&/' "$PGDIR/pg_hba.conf"
  pg_ctlcluster "$V" main reload
fi
aufraeumen

schritt "A: Neuinstallation $(basename "$NEU_DEB")"
dpkg -i "$NEU_DEB" >/dev/null
stat -c '%a %U:%G %n' /etc/openexclusa /etc/openexclusa/schluessel /etc/openexclusa/openexclusa.env /etc/openexclusa/eigentuemer.env /var/lib/openexclusa
datenbank
sed -i -e "s|^#\\?OPENEXCLUSA_BASIS_URL=.*|OPENEXCLUSA_BASIS_URL=http://localhost:$PORT|" -e "s|^#\\?OPENEXCLUSA_ADRESSE=.*|OPENEXCLUSA_ADRESSE=127.0.0.1:$PORT|" /etc/openexclusa/openexclusa.env
eigentuemer openexclusa migrieren
echo "probe-passwort-lang-1" | eigentuemer openexclusa einrichten -mandant "Beispiel GmbH" -email admin@example.com -name "Alex Admin"
dienst_start
als_dienst /usr/bin/openexclusa pruefen || true
curl -sf http://127.0.0.1:$PORT/ | grep -q '<div id="app"'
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

schritt "B: $(basename "$ALT_DEB") installieren, einrichten, Beispieldaten"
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

schritt "Update $(basename "$ALT_DEB") -> $(basename "$NEU_DEB")"
dienst_stop
dpkg -i "$NEU_DEB" >/dev/null
openexclusa version
if envdatei | runuser -u svc_openexclusa -- xargs -d '\n' sh -c 'exec env "$@" timeout 10 /usr/bin/openexclusa starten' _ >/tmp/probe-alt-schema.log 2>&1; then
  echo "FEHLER: Server startet mit altem Schema"; exit 1
fi
grep -i "migr" /tmp/probe-alt-schema.log | head -1
eigentuemer openexclusa migrieren
dienst_start
NACHHER=$(pg -d openexclusa -c "$ZAEHLE")
echo "nach Update: $NACHHER"; [ "$VORHER" = "$NACHHER" ]
cmp /etc/openexclusa/schluessel /tmp/probe-schluessel
grep -q "OPENEXCLUSA_BASIS_URL=http://localhost:$PORT" /etc/openexclusa/openexclusa.env
dienst_stop

schritt "Zurückspielen (docs/betrieb.md, „Sichern und Zurückspielen“), danach migrieren"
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
