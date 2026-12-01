#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Sicherungsschleife im Datenbank-Container von OpenExclusa (Konto postgres).
#
# Den Plan stellt man im Browser ein (Verwaltung › Installation › Sicherung);
# er steht in openexclusa.container_sicherung. Aufträge („Jetzt sichern“, vor
# einem Update) stehen in openexclusa.container_sicherung_lauf. Alle zehn
# Sekunden: Lebenszeichen schreiben, fälligen Lauf nach Zeitplan anlegen,
# einen offenen Auftrag abarbeiten, alte Sicherungen entfernen.
#
# Eine Sicherung sind drei Dateien in /sicherung (Volume „sicherung“):
#   openexclusa-<Zeit>-<Art>-<Nr>.dump        pg_dump im Format custom
#   openexclusa-<Zeit>-<Art>-<Nr>.sha256      Prüfsumme
#   openexclusa-<Zeit>-<Art>-<Nr>.schluessel  Hauptschlüssel (wenn eingestellt)
set -u
DB=openexclusa
S=openexclusa
Z=/sicherung
export PGTZ="${TZ:-Europe/Berlin}"

q() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB" "$@"; }

sichern() {
	id=$1
	art=$(q -c "SELECT art FROM $S.container_sicherung_lauf WHERE id = $id")
	mit=$(q -c "SELECT schluessel_mitsichern FROM $S.container_sicherung")
	name="openexclusa-$(date -u +%Y%m%d-%H%M%S)-$art-$id"
	if pg_dump -Fc -d "$DB" -f "$Z/.$name.tmp" 2>"$Z/.fehler"; then
		mv "$Z/.$name.tmp" "$Z/$name.dump"
		if [ "$mit" = t ]; then
			cp /geheim/db/schluessel "$Z/$name.schluessel" && chmod 0400 "$Z/$name.schluessel"
		fi
		(cd "$Z" && sha256sum "$name.dump" >"$name.sha256")
		sum=$(cut -d' ' -f1 "$Z/$name.sha256")
		size=$(stat -c %s "$Z/$name.dump")
		q -c "UPDATE $S.container_sicherung_lauf SET status = 'fertig', beendet = now(), datei = '$name.dump',
			groesse = $size, sha256 = '$sum', schluessel = '$mit' WHERE id = $id"
		echo "Sicherung fertig: $name.dump ($size Byte)"
	else
		rm -f "$Z/.$name.tmp"
		err=$(head -c 1500 "$Z/.fehler")
		printf '%s\n' "UPDATE $S.container_sicherung_lauf SET status = 'fehler', beendet = now(), fehler = :'err' WHERE id = $id" |
			q -v err="${err:-pg_dump ohne Meldung fehlgeschlagen}"
		echo "Sicherung fehlgeschlagen: $err" >&2
	fi
	rm -f "$Z/.fehler"
}

aufraeumen() {
	# Nach Zeitplan und von Hand: so viele wie eingestellt; vor Updates: die letzten drei.
	q -c "SELECT datei FROM (
		SELECT datei, row_number() OVER (PARTITION BY art = 'vor-update' ORDER BY id DESC) AS nr, art
		  FROM $S.container_sicherung_lauf WHERE status = 'fertig' AND entfernt IS NULL) l
		WHERE nr > CASE WHEN art = 'vor-update' THEN 3 ELSE (SELECT aufbewahrung FROM $S.container_sicherung) END" |
		while read -r f; do
			[ -n "$f" ] || continue
			b=${f%.dump}
			rm -f "$Z/$b.dump" "$Z/$b.sha256" "$Z/$b.schluessel"
			q -c "UPDATE $S.container_sicherung_lauf SET entfernt = now() WHERE datei = '$f'"
			echo "Alte Sicherung entfernt: $f"
		done
}

until pg_isready -q -d "$DB" 2>/dev/null; do sleep 5; done
echo "Sicherungsschleife läuft (Ziel $Z)"
# Aufträge, die beim letzten Halt mitten im Lauf waren, gelten als fehlgeschlagen.
abgebrochen=1
while :; do
	if [ "$(q -c "SELECT to_regclass('$S.container_sicherung_lauf') IS NOT NULL" 2>/dev/null)" = t ]; then
		if [ $abgebrochen = 1 ]; then
			q -c "UPDATE $S.container_sicherung_lauf SET status = 'fehler', beendet = now(),
				fehler = 'abgebrochen (Datenbank-Container wurde angehalten)' WHERE status = 'laeuft'"
			abgebrochen=0
		fi
		frei=$(df -Pk "$Z" | awk 'NR==2 {print $4 * 1024}')
		q -c "UPDATE $S.container_sicherung SET lebenszeichen = now(), ziel = '$Z', frei_bytes = ${frei:-0}"
		q -c "WITH f AS (UPDATE $S.container_sicherung SET zuletzt_geplant = current_date
			WHERE aktiv AND localtime >= uhrzeit AND (zuletzt_geplant IS NULL OR zuletzt_geplant < current_date) RETURNING 1)
			INSERT INTO $S.container_sicherung_lauf (art) SELECT 'zeitplan' FROM f"
		id=$(q -c "UPDATE $S.container_sicherung_lauf SET status = 'laeuft', begonnen = now()
			WHERE id = (SELECT id FROM $S.container_sicherung_lauf WHERE status = 'offen' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING id")
		if [ -n "$id" ]; then
			sichern "$id"
			continue
		fi
		aufraeumen
	fi
	sleep 10
done
