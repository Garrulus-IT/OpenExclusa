# Installation (Stand 0.9.0)

Diese Anleitung führt von einem leeren Server bis zur ersten Anmeldung, so wie ein Kunde installiert: Debian-Paket,
PostgreSQL auf demselben Rechner, ein Reverse Proxy mit HTTPS davor. Rechne mit einer halben Stunde. Was die
einzelnen Einstellungen bedeuten, steht in [betrieb.md](betrieb.md).

Nach jedem Schritt sagt `openexclusa pruefen`, was noch fehlt. Der Befehl liest dieselben Einstellungen wie der
Dienst, ändert nichts und meldet je Punkt **ok**, **Hinweis** oder **FEHLER** mit dem nächsten Schritt.

## Voraussetzungen

- Debian 13 oder Ubuntu 24.04 (amd64 oder arm64), 2 vCPU, 2 GB RAM, Platz für die Datenbank.
- PostgreSQL 16 oder neuer. Ubuntu 24.04 bringt 16 mit, Debian 13 bringt 17. Unter Debian 12 (15) das Repository
  von postgresql.org verwenden. Geprüft wird mit 16.
- Eine eigene (Sub-)Domain wie `exclusa.example.com`, die auf den Server zeigt, und ein Reverse Proxy, der HTTPS
  spricht. Unten stehen Beispiele für Caddy (holt das Zertifikat selbst) und nginx.
- Ausgehend nichts. Eingehend nur 443 (und 80 für das Zertifikat).

Alle Befehle als root (`sudo -i`).

## 1. Pakete

```sh
apt install postgresql caddy        # oder nginx statt caddy
apt install ./openexclusa_0.9.0_amd64.deb
```

Vorher die Herkunft prüfen: Signatur über `SHA256SUMS`, Prüfsumme, Version (betrieb.md, „Pakete prüfen“). Bei der
ersten Installation mit dem beiliegenden Programm, danach mit dem installierten:

```sh
sha256sum -c --ignore-missing SHA256SUMS
chmod +x openexclusa_linux_amd64 && ./openexclusa_linux_amd64 paket-pruefen -paket ./openexclusa_0.9.0_amd64.deb -gleiche-version
```

Statt des Pakets geht auch das Container-Abbild (betrieb.md, „Container“).

Das Paket legt an, was noch fehlt, und lässt Vorhandenes stehen:

- den Systembenutzer `svc_openexclusa`,
- `/var/lib/openexclusa` für Daten des Dienstes (Rechte 0750),
- `/etc/openexclusa/schluessel`, den Hauptschlüssel (0600, nur `svc_openexclusa`). **Gleich sichern**, getrennt von
  allem anderen: Ohne ihn lassen sich die zweiten Faktoren nicht mehr entschlüsseln.
- `/etc/openexclusa/openexclusa.env`, die Startoptionen des Dienstes (0640, Gruppe `svc_openexclusa`), und
  `/etc/openexclusa/eigentuemer.env`, die Verbindung des Eigentümers für die Shell (0600, nur root),
- den Dienst `openexclusa.service`, noch nicht gestartet.

## 2. Datenbank

Drei Rollen: Der **Eigentümer** führt Migrationen aus. Der **Server** (`openexclusa_server`) arbeitet im Namen der
angemeldeten Person mit Row-Level Security und darf die Mandantentrennung nicht umgehen. Der **Dienst**
(`openexclusa_service`) ist eine zweite Verbindung desselben Programms nur für Anmeldung, Sitzungen und
Hintergrundläufe; er liest keine Inhalte. Die Trennung sorgt dafür, dass ein Fehler in einer Abfrage für Inhalte nicht
an Passwort-Hashes oder fremde Sitzungen führt. Alle melden sich ohne Passwort über den Unix-Socket an (`peer`). Eine
Zuordnung in `pg_ident.conf` legt fest, wer welche Rolle bekommt: der Dienst `svc_openexclusa` Server und Dienst,
`root` nur den Eigentümer. So kommt das laufende Programm nie an die Eigentümer-Rolle, und in keiner Datei steht ein
Passwort.

```sh
sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE openexclusa_app NOLOGIN;
CREATE ROLE openexclusa_owner LOGIN;
CREATE ROLE openexclusa_dienst NOLOGIN;
CREATE ROLE openexclusa_server LOGIN IN ROLE openexclusa_app;
CREATE ROLE openexclusa_service LOGIN IN ROLE openexclusa_dienst;
CREATE DATABASE openexclusa OWNER openexclusa_owner;
REVOKE ALL ON DATABASE openexclusa FROM PUBLIC;
GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service;
SQL

PGDIR=$(ls -d /etc/postgresql/*/main | sort -V | tail -1)
cat >> "$PGDIR/pg_ident.conf" <<'EOF'
openexclusa     svc_openexclusa     openexclusa_server
openexclusa     svc_openexclusa     openexclusa_service
openexclusa     root                openexclusa_owner
EOF
# vor die erste "local"-Zeile, denn die erste passende Zeile gilt
sed -i '0,/^local/s//local   openexclusa     openexclusa_server,openexclusa_service,openexclusa_owner    peer map=openexclusa\n&/' "$PGDIR/pg_hba.conf"
systemctl reload postgresql
```

Die Zugangsdaten stehen schon richtig in den Dateien, die das Paket angelegt hat:
`/etc/openexclusa/openexclusa.env` (Server, für den Dienst) und `/etc/openexclusa/eigentuemer.env` (Eigentümer,
nur für root auf der Shell). Es fehlt nur die eigene Adresse:

```sh
sed -i 's|^#\?OPENEXCLUSA_BASIS_URL=.*|OPENEXCLUSA_BASIS_URL=https://exclusa.example.com|' /etc/openexclusa/openexclusa.env
```

`https://exclusa.example.com` durch die eigene Adresse ersetzen. Unter einem Unterpfad wie
`https://firma.example/exclusa` geht es auch, mit einer Einschränkung (siehe betrieb.md, „Unter einem Unterpfad“).

**Datenbank auf einem anderen Rechner:** Dann geht `peer` nicht. Stattdessen beiden Rollen ein Passwort geben
(`ALTER ROLE … PASSWORD '…'`, etwa aus `openssl rand -hex 24`), in `pg_hba.conf` `hostssl … scram-sha-256` und in
den beiden Dateien `host=<rechner> sslmode=verify-full user=… password=… dbname=openexclusa`. `openexclusa.env` behält
die Rechte 0640 (root, Gruppe `svc_openexclusa`), damit nur der Dienst das Passwort lesen kann.

## 3. Schema und erster Admin

```sh
set -a; . /etc/openexclusa/eigentuemer.env; set +a
openexclusa migrieren
openexclusa einrichten -mandant "Beispiel GmbH" -email admin@example.com -name "Alex Admin"
openexclusa betreiber -email admin@example.com      # optional: darf die Installation verwalten
```

`einrichten` fragt das Passwort des ersten Admins zweimal verdeckt ab (mindestens 12 Zeichen).

## 4. Prüfen

```sh
sudo -u svc_openexclusa openexclusa pruefen -ohne-netz
```

Als `svc_openexclusa`, damit die Rechte so geprüft werden, wie der Dienst sie sieht. Erwartet ist „0 Fehler“.
Ob der Hauptmandant einen Admin hat, prüft der Befehl mit der Eigentümer-Rolle, also nur als root
(`openexclusa pruefen -ohne-netz`; er liest dann `/etc/openexclusa/eigentuemer.env` selbst). Dass root keine
Verbindung als Server bekommt, meldet er dort als Hinweis: so ist es gewollt. Typische Meldungen:

| Meldung | Abhilfe |
|---|---|
| `Schlüssel … für andere lesbar` | `chmod 0600 /etc/openexclusa/schluessel` |
| `keine Verbindung als openexclusa_server` | Zeilen in `pg_hba.conf` und `pg_ident.conf` (Schritt 2), `systemctl reload postgresql`; läuft PostgreSQL? |
| `Dienst … fehlt` oder `keine Verbindung` | Rolle `openexclusa_service` anlegen, Zeilen in `pg_ident.conf` und `pg_hba.conf` (Schritt 2), `OPENEXCLUSA_DB_DIENST` in `openexclusa.env` |
| `Rolle … Eigentümer` | In `OPENEXCLUSA_DB` steht der Eigentümer statt `openexclusa_server` |
| `Schema … offen` | `openexclusa migrieren` mit den Zugangsdaten des Eigentümers |
| `Basis-Adresse … https` | `OPENEXCLUSA_BASIS_URL` mit `https://` (http nur für localhost) |

## 5. Reverse Proxy

**Caddy** (`/etc/caddy/Caddyfile`, holt und erneuert das Zertifikat selbst):

```caddy
exclusa.example.com {
	request_body {
		max_size 100MB
	}
	reverse_proxy 127.0.0.1:8080
}
```

Danach `systemctl reload caddy`.

**nginx** (Zertifikat etwa mit certbot):

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name exclusa.example.com;
    ssl_certificate     /etc/letsencrypt/live/exclusa.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/exclusa.example.com/privkey.pem;

    client_max_body_size 100m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 300s;
    }
}
```

`OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32` steht schon in der Vorlage: Nur dann sieht der Server die Adresse der
Besucher, und die Sperre nach Fehlversuchen trifft den Richtigen statt alle.

## 6. Starten

```sh
systemctl enable --now openexclusa
sudo -u svc_openexclusa openexclusa pruefen
```

Jetzt auch mit der Prüfung „Erreichbar“: Der Befehl ruft `https://exclusa.example.com/api/v1/gesund` auf, also über
DNS, Zertifikat und Proxy. Meldet er dort einen Hinweis, steht im Log, warum: `journalctl -u openexclusa -e`.

Dann im Browser anmelden; beim ersten Anmelden richtet der Admin die Zwei-Faktor-Anmeldung ein (Pflicht). Unter
Verwaltung die Untermandanten, Konten und Rollen anlegen.

## 7. Sichern

Zwei Teile: Datenbank und Schlüssel. Ein Beispiel für einen täglichen Lauf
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

Den Schlüssel einmal getrennt ablegen (Passwortmanager, Tresor), nicht neben die Sicherung. Dazu ab und zu einen
Anker der Audit-Kette herunterladen (Verwaltung › Installation) und ebenfalls außerhalb ablegen. Das Zurückspielen
steht in betrieb.md unter „Sichern und Zurückspielen“; einmal ausprobieren, bevor es ernst wird.

## 8. Aktualisieren

```sh
openexclusa paket-pruefen -paket ./openexclusa_<neu>_amd64.deb
systemctl stop openexclusa
apt install ./openexclusa_<neu>_amd64.deb
set -a; . /etc/openexclusa/eigentuemer.env; set +a
openexclusa migrieren
systemctl start openexclusa
sudo -u svc_openexclusa openexclusa pruefen
```

Der Server startet nicht mit einem veralteten Schema. Geprobt ohne Internet von 0.1.0 auf 0.9.0 mit
`tools/probe/installation.sh` (Ubuntu 24.04, PostgreSQL 16; Debian 13 ungeprüft). Migrationen laufen nur vorwärts; vor einem Update sichern.
Ab und zu `openexclusa audit-pruefen` (mit den Zugangsdaten des Eigentümers): prüft die Hash-Kette des Audit-Logs.

## Entfernen

`apt remove openexclusa` hält den Dienst an. Datenbank, `/etc/openexclusa` und `/var/lib/openexclusa` bleiben auch
bei `apt purge` stehen: Sie sind die Daten. Wer wirklich alles löschen will, löscht sie von Hand.
