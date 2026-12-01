#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Probe des Offline-Pakets wie auf einem Server ohne Internet: Debian 13 mit
# systemd in einem Container OHNE Netz (--network none), Paket hineinkopieren,
# installieren.sh, dann Dienst auf Port 443, Einrichtung über die API, eigene
# Wurzel, zweites installieren.sh (wie ein Update). Braucht Docker und root;
# das Grundsystem (debian:trixie mit systemd) wird vorher MIT Netz gebaut,
# so wie ein frisch installierter Debian-Server aussieht.
#
#   sudo sh tools/probe/offline.sh offline/openexclusa-offline_<v>_debian-13_amd64.tar
set -eu
tar=${1:?Offline-Paket fehlt}
[ -f "$tar" ] || { echo "$tar fehlt" >&2; exit 1; }
name=$(basename "$tar" .tar)
schritt() { echo; echo "=== $*"; }
c=oe-offline-probe
im() { docker exec "$c" "$@"; }
aufraeumen() { docker rm -f "$c" >/dev/null 2>&1 || true; }
trap aufraeumen EXIT INT TERM

# OE_PROBE_ABBILD: fertiges Abbild mit systemd statt debian:trixie (nur für
# Proben mit einem Paket für ein anderes Ziel, etwa Ubuntu).
abbild=${OE_PROBE_ABBILD:-oe-debian13-systemd}
schritt "Grundsystem mit systemd (mit Netz gebaut, wie eine frische Installation)"
if [ -z "${OE_PROBE_ABBILD:-}" ]; then
arbeit=$(mktemp -d)
cat >"$arbeit/Dockerfile" <<'EOF'
FROM debian:trixie
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      systemd systemd-sysv dbus curl ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/sbin/policy-rc.d
# policy-rc.d gibt es nur im Docker-Abbild (verbietet Dienste zu starten), nicht
# auf einem echten Debian-Server.
CMD ["/sbin/init"]
EOF
docker build -q -t oe-debian13-systemd "$arbeit"
rm -rf "$arbeit"
fi

schritt "Container OHNE Netz starten"
aufraeumen
docker run -d --name "$c" --network none --privileged --cgroupns=host \
	-v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock "$abbild" /sbin/init >/dev/null
i=0; until im systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do i=$((i+1)); [ $i -lt 60 ] || { im systemctl --failed || true; exit 1; }; sleep 1; done
netze=$(im ls /sys/class/net | tr '\n' ' ')
echo "Netzschnittstellen: $netze"
[ "$netze" = "lo " ] || { echo "FEHLER: Container hat Netz"; exit 1; }
im sh -c '. /etc/os-release; echo "$PRETTY_NAME"'
if im dpkg -s postgresql >/dev/null 2>&1; then echo "FEHLER: PostgreSQL schon da"; exit 1; fi

schritt "Offline-Paket hineinkopieren, prüfen, installieren"
docker cp "$tar" "$c:/root/"
docker cp "$tar.sha256" "$c:/root/"
im sh -c "cd /root && sha256sum -c $name.tar.sha256 && tar -xf $name.tar"
im sh -c "cd /root/$name && sh installieren.sh -pruefen -unsigniert"
im sh -c "cd /root/$name && sh installieren.sh -unsigniert" | tee /tmp/offline-install.log
grep -q 'OpenExclusa ist installiert' /tmp/offline-install.log
grep -q '/einrichtung#' /tmp/offline-install.log
im sh -c 'psql --version; openexclusa version'

schritt "Dienst auf Port 443"
im systemctl is-active postgresql openexclusa.socket openexclusa.service
im sh -c "ss -ltn | grep -q ':443 '"
i=0; until im curl -sk https://127.0.0.1/api/v1/gesund 2>/dev/null | grep -q '"einrichtung":true'; do i=$((i+1)); [ $i -lt 60 ] || { im journalctl -u openexclusa -n 30 --no-pager; exit 1; }; sleep 1; done
im openexclusa einrichtungslink >/tmp/offline-link.log
fp=$(sed -n 's/^    \([0-9A-F][0-9A-F]:[0-9A-F:]*\)$/\1/p' /tmp/offline-link.log | head -1)
[ -n "$fp" ] || { cat /tmp/offline-link.log; exit 1; }
im sh -c "echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256" | grep -q "=$fp$"
echo "Fingerabdruck des vorläufigen Zertifikats stimmt: $fp"

schritt "Einrichtung über die API, eigene Wurzel"
im sh -c '
set -eu
openexclusa einrichtungslink >/tmp/link.log
token=$(sed -n "s|.*/einrichtung#||p" /tmp/link.log | head -1)
jar=/tmp/jar
api() { curl -sk -b $jar -c $jar -H "Content-Type: application/json" -X "$1" "https://127.0.0.1$2" ${3:+-d "$3"}; }
api POST /api/v1/einrichtung/start "{\"token\":\"$token\"}" | grep -q adressen
api POST /api/v1/einrichtung/https "{\"art\":\"eigene-ca\",\"adressen\":[\"127.0.0.1\"]}" | grep -q wurzel_pem
api POST /api/v1/einrichtung/fertig "{\"mandant\":\"Beispiel GmbH\",\"admin\":{\"name\":\"Alex Admin\",\"email\":\"admin@example.com\",\"passwort\":\"probe-passwort-lang-1\"},\"adressen\":[\"127.0.0.1\"]}" | grep -q "\"adresse\":\"https://127.0.0.1\""
i=0; until curl -sk https://127.0.0.1/openexclusa-wurzel.crt -o /tmp/wurzel.pem 2>/dev/null && curl -sf --cacert /tmp/wurzel.pem https://127.0.0.1/api/v1/gesund | grep -q "\"zustand\":\"ok\""; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 0.5; done
openssl x509 -in /tmp/wurzel.pem -noout -subject
openexclusa einrichtungslink | grep -q "ist eingerichtet"
'
echo "Eingerichtet, Server antwortet mit dem Zertifikat der eigenen Wurzel"

schritt "Prüfen als Dienst"
im sh -c 'runuser -u svc_openexclusa -- openexclusa pruefen -ohne-netz' || { echo "FEHLER: pruefen"; exit 1; }

schritt "installieren.sh ein zweites Mal (wie ein Update)"
im sh -c "cd /root/$name && sh installieren.sh -unsigniert" >/tmp/offline-zweites.log
im systemctl is-active openexclusa.service
im sh -c 'curl -sf --cacert /tmp/wurzel.pem https://127.0.0.1/api/v1/gesund' | grep -q '"zustand":"ok"'

schritt "Neustart des Containers (wie ein Reboot)"
docker restart "$c" >/dev/null
i=0; until im curl -sk https://127.0.0.1/api/v1/gesund 2>/dev/null | grep -q '"zustand":"ok"'; do i=$((i+1)); [ $i -lt 60 ] || { im journalctl -u openexclusa -n 30 --no-pager; exit 1; }; sleep 1; done
echo
echo "Offline-Probe in Ordnung: $(im openexclusa version), $(im psql --version)"
