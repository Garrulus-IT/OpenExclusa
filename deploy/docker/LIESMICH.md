# OpenExclusa mit Docker

OpenExclusa läuft mit Docker für sich allein: das Programm und seine eigene PostgreSQL, eine Datei `compose.yaml`, eigene
Volumes. Kein gemeinsamer Stack mit anderen Programmen, keine gemeinsame Datenbank. Auf der Kommandozeile nur drei
Schritte, alles Weitere im Browser. *English below.*

## Voraussetzungen

- Linux mit Docker Engine ab 25 und Docker Compose ab 2.23 (wegen `configs` mit Inhalt). Debian 13:
  `apt install docker.io docker-compose`. Ohne Internet: Offline-Paket (unten).
- Ein Port für HTTPS (Vorgabe 8443) ist frei.
- Die Abbilder `localhost/openexclusa:<version>` und `postgres:17.7` sind geladen oder ladbar.

## Installieren

```sh
mkdir openexclusa && cd openexclusa         # compose.yaml hier hineinlegen
docker compose up -d
docker compose logs openexclusa              # Einmal-Link zur Einrichtung
```

Beim ersten Start erzeugt der Datenbank-Container alle Passwörter und den Hauptschlüssel selbst (Volume `geheim`,
Dateien mit Rechten 0400). Sie stehen weder in `compose.yaml` noch in einer `.env`-Datei. Die Datenbank ist nach außen
nicht erreichbar.

Im Log steht ein Link wie `https://<Adresse des Docker-Hosts>:8443/einrichtung#…`. Den Teil in spitzen Klammern durch
Namen oder Adresse des Docker-Hosts ersetzen (oder vorher `OPENEXCLUSA_NAMEN` setzen, siehe unten) und im Browser
öffnen. Der Browser warnt vor dem vorläufigen Zertifikat: nur weiter, wenn er denselben SHA-256-Fingerabdruck zeigt
wie das Log. Die Einrichtung fragt:

1. **Hauptmandant und ersten Admin** (zugleich Betreiber). Beim ersten Anmelden richtet er den zweiten Faktor ein.
2. **Adresse und HTTPS:** Name des Docker-Hosts, eigene Wurzel (OpenExclusa stellt sich das Zertifikat selbst aus und
   erneuert es) oder eigenes Zertifikat hochladen.

Danach startet OpenExclusa mit der neuen Adresse neu (im Container, ohne Zutun). Neuer Link, falls er abgelaufen ist:
`docker compose restart openexclusa`.

Alles Weitere in der Oberfläche unter **Verwaltung › Installation**: Adresse und Zertifikat, Betriebsart (hinter
einem Reverse Proxy), Netzfreigabe, Mail, Zwei-Faktor-Regel, **Sicherung**; unter Verwaltung › Verzeichnis LDAPS oder
OIDC; unter Verwaltung › Active Directory › Anbindungen die Schnittstellen zu OpenPforte, OpenInventar, OpenChronik und zum DMS.
Heikle Änderungen verlangen den aktuellen Code aus der Authenticator-App und stehen im Audit-Log.

## Einstellungen in compose.yaml

Nur, wenn die Vorgaben nicht passen. Entweder oben in `compose.yaml` ändern oder eine Datei `.env` daneben:

| Variable | Vorgabe | Bedeutung |
| --- | --- | --- |
| `OPENEXCLUSA_PORT` | `8443` | Port für HTTPS auf dem Docker-Host |
| `OPENEXCLUSA_PROXY_PORT` | `127.0.0.1:8080` | Port für einen Reverse Proxy (HTTP, nur vom Docker-Host erreichbar) |
| `OPENEXCLUSA_NAMEN` | leer | Name(n) des Docker-Hosts für den Link, z. B. `konten.firma.local,10.0.0.5` |
| `TZ` | `Europe/Berlin` | Zeitzone für den Zeitplan der Sicherung |

Mehrere Programme der Familie auf einem Docker-Host: je Programm ein eigener Ordner mit eigener `compose.yaml` und
eigenen Ports. Sie sprechen nur über ihre Schnittstellen (HTTPS) miteinander, mit Adresse und Schlüssel, die man im
Browser einträgt.

**Hinter einem Reverse Proxy:** In der Oberfläche unter Verwaltung › Installation › Betriebsart auf „Hinter einem
Reverse Proxy“ stellen und die öffentliche Adresse eintragen. Im Container lauscht OpenExclusa dann auf Port 8080 (das
Feld „Adresse, auf der OpenExclusa lauscht“ gilt im Container nicht); der Proxy erreicht ihn über
`OPENEXCLUSA_PROXY_PORT`. Als vertrauten Proxy die Adresse eintragen, von der der Proxy kommt (bei einem Proxy auf dem
Docker-Host meist das Gateway des Docker-Netzes, z. B. `172.18.0.1`). Kommt man nicht mehr hinein:
`docker compose exec openexclusa openexclusa betriebsart-zuruecksetzen && docker compose restart openexclusa`.

## Sichern und Zurückspielen

Gesichert wird im Datenbank-Container (dort gibt es `pg_dump` in passender Version), in das Volume `sicherung`.
Einstellen im Browser unter Verwaltung › Installation › Sicherung: täglich zur Uhrzeit (Vorgabe 02:30), Anzahl
(Vorgabe 14), Hauptschlüssel mitsichern (Vorgabe an), „Jetzt sichern“. Vor jedem Update mit neuen Migrationen sichert
OpenExclusa von selbst und migriert erst, wenn die Sicherung fertig ist (die letzten drei bleiben).

Eine Sicherung sind drei Dateien: `openexclusa-<Zeit>-<Art>-<Nr>.dump` (pg_dump), `.sha256` und `.schluessel`.
**Wer das Volume `sicherung` hat, hat mit dem Schlüssel alles.** Es auf eigenen Speicher legen (in `compose.yaml` statt
`sicherung:/sicherung` einen Ordner wie `/srv/sicherung/openexclusa:/sicherung`) und schützen, oder den Schlüssel
getrennt aufbewahren und das Mitsichern abschalten. Den Schlüssel selbst holen:
`docker compose exec db cat /geheim/db/schluessel`.

Zurückspielen:

```sh
docker compose stop openexclusa
docker compose exec db sh /werkzeug/zurueckspielen.sh                   # Liste
docker compose exec db sh /werkzeug/zurueckspielen.sh <datei>.dump
docker compose up -d
```

Das Skript prüft die Prüfsumme, benennt die bisherige Datenbank in `openexclusa_vor_<Zeit>` um (sie bleibt, bis man sie
löscht) und spielt die Sicherung ein. Liegt ein anderer Hauptschlüssel bei, übernimmt es ihn (der alte bleibt als
`schluessel.vor-<Zeit>`).

## Aktualisieren

Neues Abbild laden (`docker load -i openexclusa_<neu>_amd64.oci.tar` oder Offline-Paket), in `compose.yaml` die
Versionsnummer bei `image: localhost/openexclusa:` ändern, dann `docker compose up -d`. Stehen Migrationen an, sichert
OpenExclusa vorher und migriert dann. Schlägt die Sicherung fehl, migriert es nicht und beendet sich mit der Meldung
im Log. Zurück zur alten Version: alte Versionsnummer eintragen und die Sicherung „vor Update“ zurückspielen.

## Ohne Internet (Offline-Paket)

Auf einem Rechner mit Internet und Docker, im Repository:

```sh
go run ./tools/build -ziele linux/amd64
sh deploy/docker/offline-paket.sh -dist dist -mit-docker
```

Ergebnis: `dist/openexclusa-docker-offline_<version>_amd64.tar` und `.tar.sha256`. Die Prüfsumme über einen zweiten Weg
übermitteln. Auf dem Server (Debian 13, ohne Internet):

```sh
sha256sum -c openexclusa-docker-offline_<version>_amd64.tar.sha256
tar xf openexclusa-docker-offline_<version>_amd64.tar
sudo sh openexclusa-docker-offline_<version>_amd64/laden.sh      # prüft, installiert Docker bei Bedarf, lädt, legt /opt/openexclusa an
cd /opt/openexclusa && sudo docker compose up -d && sudo docker compose logs openexclusa
```

`laden.sh` prüft jede Datei gegen `SHA256SUMS` und lehnt fremde Dateien ab. Für ein Update dasselbe mit dem neuen
Paket: Es sichert die alte `compose.yaml` als `compose.yaml.vor-<version>` und legt die neue hin; dann `docker compose up -d`.

## Notfall

- Ausgesperrt durch die Betriebsart: siehe oben.
- Sperre oder zweiter Faktor eines Kontos: `docker compose exec openexclusa openexclusa entsperren -email …` bzw.
  `zweifaktor-zuruecksetzen -email …`.
- Protokoll: `docker compose logs -f openexclusa db`.

## Geprüft und ungeprüft (Stand 0.9.1)

Geprüft mit `tools/probe/docker.sh` (Docker 29, Compose 5) mit einem Ersatz-Abbild für PostgreSQL 16 aus Ubuntu-Paketen:
Start ohne Internet, Link und Fingerabdruck, Einrichtung mit eigener Wurzel, Rechte der Geheimnisse, Härtung, Sichern,
Zurückspielen, Update mit Sicherung vorher; Offline-Paket bauen, prüfen und laden. **Ungeprüft:** das echte Abbild
`postgres:17.7` (prüft die CI auf GitHub), Docker-Pakete aus dem Debian-13-Spiegel und `laden.sh` auf einem Debian 13
ohne Docker, Docker Desktop unter Windows, Podman.

---

# OpenExclusa with Docker (English)

OpenExclusa runs on its own: the program and its own PostgreSQL, one `compose.yaml`, its own volumes. Three steps on
the command line, everything else in the browser.

```sh
mkdir openexclusa && cd openexclusa         # put compose.yaml here
docker compose up -d
docker compose logs openexclusa              # one-time setup link
```

On first start the database container generates all passwords and the master key itself (volume `geheim`, files with
mode 0400); they are never in `compose.yaml` or a `.env` file, and the database is not published. Open the link from
the log, replacing the part in angle brackets with the name or address of the Docker host (or set `OPENEXCLUSA_NAMEN`
beforehand). Continue only if the browser shows the same SHA-256 fingerprint as the log. Setup asks for the main
tenant and the first admin, then the address and HTTPS (own root that renews itself, or upload your own certificate).

Everything else is in Administration › Installation: address and certificate, operating mode (behind a reverse proxy:
OpenExclusa then listens on port 8080 in the container, published as `OPENEXCLUSA_PROXY_PORT`), network release, mail,
two-factor rule and **backup**. Sensitive changes need the current code from the authenticator app and are logged.

Settings in `compose.yaml` or a `.env` file next to it: `OPENEXCLUSA_PORT` (8443), `OPENEXCLUSA_PROXY_PORT`
(127.0.0.1:8080), `OPENEXCLUSA_NAMEN`, `TZ`. Several programs of the family on one host: one folder and own ports each;
they only talk through their interfaces.

**Backup** runs in the database container into the volume `sicherung`, scheduled in the browser; before every update
with new migrations OpenExclusa backs up first and only then migrates. Whoever has the volume and the key has
everything: protect it, or keep the key separately. **Restore:** `docker compose stop openexclusa`,
`docker compose exec db sh /werkzeug/zurueckspielen.sh <file>.dump`, `docker compose up -d`. **Update:** load the new
image, change the version after `image: localhost/openexclusa:`, `docker compose up -d`. **Offline:** build
`sh deploy/docker/offline-paket.sh -dist dist -mit-docker` on a machine with internet, then on the server
`sudo sh <package>/laden.sh` and `docker compose up -d` in `/opt/openexclusa`.

Untested: the real `postgres:17.7` image (checked by CI), Docker packages from the Debian 13 mirror, Docker Desktop on
Windows, Podman.
