#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# OpenExclusa mit Docker, ohne Internet: Inhalt des Offline-Pakets prüfen,
# Docker bei Bedarf aus den mitgelieferten Paketen installieren, Abbilder
# laden und den Ordner für compose.yaml anlegen.
#
#   sudo sh laden.sh                 prüfen, laden, Ordner /opt/openexclusa
#   sudo sh laden.sh -ordner <pfad>  anderer Ordner
#   sh laden.sh -pruefen             nur prüfen
set -eu
cd "$(dirname "$0")"
ordner=/opt/openexclusa
nurpruefen=
while [ $# -gt 0 ]; do
	case "$1" in
	-ordner) ordner=${2:?}; shift 2 ;;
	-pruefen) nurpruefen=1; shift ;;
	*) echo "unbekannte Option $1" >&2; exit 2 ;;
	esac
done
echo "== Prüfsummen"
sha256sum -c --strict --quiet SHA256SUMS
fremd=$(find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do
	awk -v n="$f" '$2 == n {g=1} END {exit !g}' SHA256SUMS || echo "$f"
done)
[ -z "$fremd" ] || { echo "Dateien ohne Prüfsumme: $fremd" >&2; exit 1; }
read -r version arch pg <ZIEL
echo "OpenExclusa $version ($arch), PostgreSQL $pg: alles vollständig."
[ -z "$nurpruefen" ] || exit 0
[ "$(id -u)" = 0 ] || { echo "Bitte mit sudo." >&2; exit 1; }

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
	[ -f pakete/Packages ] || { echo "Docker fehlt, und das Paket enthält keine Docker-Pakete (-mit-docker)." >&2; exit 1; }
	echo "== Docker aus den mitgelieferten Paketen installieren"
	liste=$(cat pakete/LISTE)
	quelle=$(mktemp)
	echo "deb [trusted=yes] file:$(pwd)/pakete ./" >"$quelle"
	# shellcheck disable=SC2086
	apt-get -o "Dir::Etc::SourceList=$quelle" -o "Dir::Etc::SourceParts=/dev/null" -o "APT::Get::List-Cleanup=0" update -q
	# shellcheck disable=SC2086
	apt-get -o "Dir::Etc::SourceList=$quelle" -o "Dir::Etc::SourceParts=/dev/null" install -y --no-install-recommends $liste
	rm -f "$quelle"
	systemctl enable --now docker >/dev/null 2>&1 || true
fi
echo "== Abbilder laden"
docker load -i "openexclusa_${version}_${arch}.oci.tar"
docker load -i "$(echo "$pg" | tr ':/' '__').tar"
mkdir -p "$ordner"
if [ -f "$ordner/compose.yaml" ]; then
	cp "$ordner/compose.yaml" "$ordner/compose.yaml.vor-$version"
	echo "Vorhandene compose.yaml gesichert als compose.yaml.vor-$version"
fi
cp compose.yaml "$ordner/compose.yaml"
echo
echo "Fertig. Weiter (Anleitung: LIESMICH.md):"
echo "  cd $ordner && docker compose up -d && docker compose logs openexclusa"
