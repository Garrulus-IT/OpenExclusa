# Installation (Stand 0.12.0)

Von einem leeren Server bis zur ersten Anmeldung, so wie ein Kunde installiert: PostgreSQL und das Debian-Paket
installieren, den Link öffnen, den das Paket ausgibt, und im Browser einrichten. HTTPS macht OpenExclusa selbst;
ein Reverse Proxy ist nicht nötig. Rechne mit zehn Minuten. Was die einzelnen Einstellungen bedeuten, steht in
[betrieb.md](betrieb.md).

`openexclusa pruefen` sagt jederzeit, was noch fehlt. Der Befehl liest dieselben Einstellungen wie der Dienst,
ändert nichts und meldet je Punkt **ok**, **Hinweis** oder **FEHLER** mit dem nächsten Schritt.

## Voraussetzungen

- Debian 13 oder Ubuntu 24.04 (amd64 oder arm64) mit systemd, 2 vCPU, 2 GB RAM, Platz für die Datenbank.
- PostgreSQL 16 oder neuer aus dem System (Debian 13 bringt 17, Ubuntu 24.04 bringt 16). Geprüft wird mit 16.
- Ein Name oder eine feste IP-Adresse, unter der die Browser den Server erreichen, z. B. `konten.example.com`.
- Ein Active Directory, erreichbar über LDAPS (Port 636) vom Server aus, und ein Dienstkonto mit delegierten Rechten
  (`tools/ad/rechte-delegieren.ps1`, siehe betrieb.md, „Kontenverwaltung im Active Directory“).
- Port 443 frei (kein anderer Webserver darauf). Ausgehend nichts.

Ohne Internet auf dem Server: [Offline-Paket](#ohne-internet) statt der beiden `apt install`-Zeilen.

Alle Befehle als root (`sudo -i`).

## 1. Installieren

Vorher die Herkunft des Pakets prüfen (Signatur über `SHA256SUMS`, betrieb.md, „Pakete prüfen“):

```sh
sha256sum -c --ignore-missing SHA256SUMS
chmod +x openexclusa_linux_amd64 && ./openexclusa_linux_amd64 paket-pruefen -paket ./openexclusa_0.12.0_amd64.deb -gleiche-version
```

Dann:

```sh
apt install postgresql
apt install ./openexclusa_0.12.0_amd64.deb
```

Das Paket richtet sich mit `openexclusa installieren` selbst ein und meldet jeden Schritt:

- Systembenutzer `svc_openexclusa`, `/var/lib/openexclusa` (0750),
- `/etc/openexclusa/schluessel`, den **Hauptschlüssel** (0600, nur `svc_openexclusa`). **Gleich sichern**, getrennt
  von allem anderen: Ohne ihn lassen sich zweite Faktoren, Zertifikate und Geheimnisse nicht mehr entschlüsseln.
- `/etc/openexclusa/openexclusa.env` (Startoptionen, 0640) und `/etc/openexclusa/eigentuemer.env` (Verbindung
  des Eigentümers für die Shell, 0600, nur root),
- in PostgreSQL die Rollen und die Datenbank `openexclusa`, Zeilen in `pg_hba.conf` und `pg_ident.conf` (die
  vorherige Fassung bleibt als `*.vor-openexclusa` liegen), das Schema,
- `openexclusa.socket` (Port 443) und `openexclusa.service`, gestartet.

Vorhandenes bleibt unverändert; der Befehl lässt sich jederzeit wiederholen (`sudo openexclusa installieren`). Am
Ende steht der Link zur Einrichtung:

```text
Einrichtung im Browser öffnen (gilt 120 Minuten, nur einmal bis „Fertig“):

    https://konten/einrichtung#…
    https://10.20.0.15/einrichtung#…

Der Browser warnt vor dem vorläufigen Zertifikat. Weiter nur, wenn er diesen
SHA-256-Fingerabdruck zeigt:

    3C:8E:…:44:11
```

Einen neuen Link (der alte wird ungültig) gibt `sudo openexclusa einrichtungslink` aus.

## 2. Einrichten im Browser

Den Link auf einem Rechner im selben Netz öffnen. Der Browser warnt, weil das Zertifikat vorläufig und
selbstsigniert ist; in den Details des Zertifikats den SHA-256-Fingerabdruck mit dem aus der Ausgabe vergleichen und
nur bei Gleichheit fortfahren. Die Seite fragt in drei Schritten (auch auf Englisch, Knopf oben rechts):

1. **Hauptmandant und erster Admin:** Name der Organisation, Name, E-Mail-Adresse und Passwort (mindestens
   12 Zeichen). Der erste Admin ist auch Betreiber der Installation.
2. **Adresse und HTTPS:** die Namen und IP-Adressen, unter denen OpenExclusa erreichbar ist (die erste ist die
   Adresse der Oberfläche), und das Zertifikat:
   - **Eigene Wurzel (empfohlen):** OpenExclusa stellt sich das Serverzertifikat selbst aus und erneuert es
     30 Tage vor Ablauf. Die Wurzel gilt per Name Constraints nur für die eingetragenen Namen und Adressen und
     nur für Serverzertifikate (keine Code-Signatur, keine Mail-Zertifikate); wer den Server übernimmt, kann damit
     keine fremden Seiten, Programme oder Mails fälschen. Öffentliche Endungen wie `de` oder `co.uk` und Namen, die
     einen anderen der Liste schon umfassen, nimmt OpenExclusa deshalb nicht an.
   - **Eigenes Zertifikat:** Zertifikat mit Kette und Schlüssel (PEM) aus der eigenen PKI; erneuern musst du es dann
     selbst (Verwaltung → Installation).
3. **Prüfen und fertig:** Mit „Einrichtung abschließen“ wird alles in einem Schritt gespeichert, der Link wird
   ungültig, und OpenExclusa antwortet ab sofort mit dem neuen Zertifikat.

Bei eigener Wurzel bietet die letzte Seite die Wurzel zum Herunterladen an (später auch unter
`https://<adresse>/openexclusa-wurzel.crt` und in der Verwaltung). Sie auf jedem Gerät installieren, das
OpenExclusa öffnet (Windows: „Vertrauenswürdige Stammzertifizierungsstellen“, per Gruppenrichtlinie für alle;
Handy: Profil bzw. Sicherheitseinstellungen) und den Fingerabdruck dabei vergleichen.

Danach unter der Adresse anmelden; beim ersten Anmelden richtet der Admin die Zwei-Faktor-Anmeldung ein (Pflicht).
Unter Verwaltung legt er Untermandanten, Konten und Rollen an.

Wer lieber auf der Shell einrichtet: `openexclusa einrichten` (betrieb.md, „Einrichten“) schließt die Einrichtung
im Browser; Adresse und Zertifikat fehlen dann, also nur zusammen mit einem Reverse Proxy (unten).

Danach im Browser weiter (alles in der Oberfläche, nichts auf der Shell):

- **Verwaltung › Installation** (Betreiber): **Netzfreigabe** für das Netz der Domänencontroller und, falls
  angebunden, für DMS und Ticketsystem (ohne sie baut OpenExclusa keine Verbindung auf), Mail-Server, Zwei-Faktor-Regel, Adresse und Zertifikat, **Betriebsart**
  (HTTPS durch OpenExclusa oder hinter einem Reverse Proxy, mit vertrauten Proxies), Anker der Audit-Kette,
  Erscheinungsbild der Installation.
- **Verwaltung › Verzeichnis** und **Active Directory:** Anbindung mit dem Dienstkonto, Freigaben, Vorlagen,
  Rechteprüfung, Anbindungen an DMS und Ticketsystem (handbuch.md, „Einrichten“ und „Protokolle“).

## 3. Prüfen

```sh
sudo -u svc_openexclusa openexclusa pruefen
```

Als `svc_openexclusa`, damit die Rechte so geprüft werden, wie der Dienst sie sieht. Erwartet ist „0 Fehler“; die
Zeile „HTTPS“ nennt Adresse, Art und Laufzeit des Zertifikats, „Erreichbar“ den Abruf über die Adresse. Als root
prüft der Befehl zusätzlich die Einrichtung (er liest dann `/etc/openexclusa/eigentuemer.env`). Typische Meldungen:

| Meldung | Abhilfe |
|---|---|
| `Schlüssel … für andere lesbar` | `chmod 0600 /etc/openexclusa/schluessel` |
| `keine Verbindung als openexclusa_server` | läuft PostgreSQL? `sudo openexclusa installieren` |
| `Schema … offen` | `sudo openexclusa installieren` |
| `Einrichtung im Browser noch offen` | Link mit `sudo openexclusa einrichtungslink` |
| `… antwortet nicht` | `journalctl -u openexclusa -e`; Port 443 frei? Firewall? |

## 4. Sichern

Zwei Teile: Datenbank und Hauptschlüssel. Ein Beispiel für einen täglichen Lauf
(`/etc/cron.daily/openexclusa-sicherung`, ausführbar, Ziel nach Bedarf):

```sh
#!/bin/sh
set -e
set -a; . /etc/openexclusa/eigentuemer.env; set +a
ziel=/var/backups/openexclusa/$(date +%F)
install -d -m 0700 "$ziel"
pg_dump -d "$OPENEXCLUSA_DB_EIGENTUEMER" -Fc -f "$ziel/openexclusa.dump"
find /var/backups/openexclusa -mindepth 1 -maxdepth 1 -mtime +14 -exec rm -r {} +
```

Den Schlüssel einmal getrennt ablegen (Passwortmanager, Tresor), nicht neben die Sicherung. Zertifikat und Wurzel
liegen verschlüsselt in der Datenbank und sind in der Sicherung enthalten. Das Zurückspielen steht in betrieb.md
unter „Sichern und Zurückspielen“; einmal ausprobieren, bevor es ernst wird.

## 5. Aktualisieren

```sh
openexclusa paket-pruefen -paket ./openexclusa_<neu>_amd64.deb
apt install ./openexclusa_<neu>_amd64.deb
```

Das Paket ruft wieder `openexclusa installieren` auf: Migrationen, Neustart, Prüfung. Migrationen laufen nur
vorwärts; vor einem Update sichern. Geprobt ohne Internet von 0.1.0 auf 0.9.0 mit `tools/probe/installation.sh`.
Ab und zu `openexclusa audit-pruefen` (mit den Zugangsdaten des Eigentümers): prüft die Hash-Kette des Audit-Logs.

## Ohne Internet

Für Server ohne Zugang ins Internet gibt es ein **Offline-Paket**: eine Datei mit OpenExclusa, PostgreSQL und allen
Abhängigkeiten aus dem Debian-Spiegel, signiert wie die Pakete. Gebaut wird es auf einem Rechner mit Internet
(betrieb.md, „Ohne Internet“). Auf dem Server:

```sh
sha256sum -c openexclusa-offline_0.12.0_debian-13_amd64.tar.sha256
tar -xf openexclusa-offline_0.12.0_debian-13_amd64.tar
cd openexclusa-offline_0.12.0_debian-13_amd64
sh installieren.sh -pruefen -abdruck <kennung>      # nur prüfen, ändert nichts
sh installieren.sh -abdruck <kennung>
```

Das Offline-Paket für Debian 13 (amd64) baut die CI bei jedem Stand auf `main` mit (Artefakt
`openexclusa-offline-debian-13-<commit>`) und installiert es zur Probe in einem Debian-13-Container mit systemd und
ohne Netz (`tools/probe/offline.sh`). Das Artefakt der CI ist unsigniert; signiert
wird es danach offline bei Garrulus IT (betrieb.md, „Pakete prüfen“). Ein unsigniertes Paket nur mit
`sh installieren.sh -unsigniert` und nur, wenn die Prüfsumme der `.tar` über einen zweiten Weg verglichen ist.

`<kennung>` ist die Kennung des Signaturschlüssels (16 Hexziffern, derzeit `b7ba49cf02e0fb6d`) aus einer **zweiten Quelle** (Website, Brief,
Telefon), nie aus dem Paket selbst. `installieren.sh` prüft Signatur und alle Prüfsummen, ob System und Architektur
passen, und installiert dann PostgreSQL und OpenExclusa mit apt aus einer Paketliste, die nur das Paket kennt; die
Paketquellen des Systems werden nicht gefragt. Danach steht wie oben der Link zur Einrichtung. Updates: neues
Offline-Paket, `sh installieren.sh` (ohne `-abdruck`; geprüft wird dann mit dem installierten Programm).

## Hinter einem Reverse Proxy

Wer schon einen Reverse Proxy mit HTTPS betreibt (Caddy, nginx) oder OpenExclusa unter einem Unterpfad neben anderen
Seiten braucht, stellt das am einfachsten im Browser ein: **Verwaltung › Installation › Betriebsart** (öffentliche
Adresse, Adresse zum Lauschen, vertraute Proxies; mit Code aus der App, danach startet der Dienst neu). Passt die
Einstellung nicht und die Oberfläche ist nicht mehr erreichbar: `sudo openexclusa betriebsart-zuruecksetzen` und
`systemctl restart openexclusa`.

Regeln dabei: Der Dienst lauscht auf einem Port ab 1024 (der Proxy nimmt 443 an); mit `http://localhost` nur auf
127.0.0.1. Vertraute Proxies sind einzelne Adressen oder enge Netze (IPv4 höchstens /8, IPv6 höchstens /32): Wer aus
ihnen kommt, bestimmt per `X-Forwarded-For` die Adresse für Drosselung, Sperren und Protokoll. Port 443 von
`openexclusa.socket` bedient OpenExclusa hinter dem Proxy nicht mehr; Verbindungen dorthin werden sofort geschlossen.
Läuft der Proxy auf demselben Rechner und braucht 443 selbst: `systemctl disable --now openexclusa.socket`.

Ohne Einrichtung im Browser geht es auch über die Startoptionen; sie gehen der Einstellung im Browser vor. Dann bleibt Port 443 dem Proxy, und OpenExclusa lauscht nur
lokal mit HTTP:

```sh
cat >> /etc/openexclusa/openexclusa.env <<'EOF'
OPENEXCLUSA_BASIS_URL=https://konten.example.com
OPENEXCLUSA_ADRESSE=127.0.0.1:8080
OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32
EOF
openexclusa installieren      # schaltet openexclusa.socket ab und startet neu
set -a; . /etc/openexclusa/eigentuemer.env; set +a
openexclusa einrichten -mandant "Beispiel GmbH" -email admin@example.com -name "Alex Admin"
openexclusa betreiber -email admin@example.com
```

`einrichten` fragt das Passwort des ersten Admins zweimal verdeckt ab. Die Einrichtung im Browser gibt es in dieser
Betriebsart nicht. Proxy-Beispiele:

**Caddy** (`/etc/caddy/Caddyfile`, holt und erneuert das Zertifikat selbst):

```caddy
konten.example.com {
	request_body {
		max_size 10MB
	}
	reverse_proxy 127.0.0.1:8080
}
```

**nginx** (Zertifikat etwa mit certbot):

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name konten.example.com;
    ssl_certificate     /etc/letsencrypt/live/konten.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/konten.example.com/privkey.pem;

    client_max_body_size 10m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
    }
}
```

`OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32`: Nur dann sieht der Server die Adresse der Besucher, und die Sperre nach
Fehlversuchen trifft den Richtigen statt alle. Installationen bis 0.1.0 laufen so weiter: Das Update erkennt
`OPENEXCLUSA_BASIS_URL` und lässt die Betriebsart, wie sie ist.

## Datenbank auf einem anderen Rechner

Dann geht `peer` nicht. Rollen und Datenbank dort anlegen wie in betrieb.md unter „Datenbank“, den Rollen Passwörter
geben (`openssl rand -hex 24`), in `pg_hba.conf` `hostssl … scram-sha-256` und in `eigentuemer.env` bzw.
`openexclusa.env` `host=<rechner> sslmode=verify-full user=… password=… dbname=openexclusa`. `openexclusa
installieren` erkennt die fremde Verbindung, legt dann lokal nichts an und führt nur die Migrationen aus.
`openexclusa.env` behält die Rechte 0640 (root, Gruppe `svc_openexclusa`), damit nur der Dienst das Passwort lesen
kann.

## Entfernen

`apt remove openexclusa` hält Dienst und Socket an. Datenbank, `/etc/openexclusa` und `/var/lib/openexclusa`
bleiben auch bei `apt purge` stehen: Sie sind die Daten. Wer wirklich alles löschen will, löscht sie von Hand.
