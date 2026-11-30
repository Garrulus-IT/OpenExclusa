# OpenExclusa mit Docker

Für eine Probeinstallation auf einem Rechner mit Docker (Linux-VM oder Windows mit Docker Desktop). Rechne mit einer
Viertelstunde. Der Rechner braucht keinen Internetzugang, wenn die Abbilder vorher geladen sind.

## 1. Dateien und Abbilder

In einen Ordner legen: `compose.yaml`, `rollen.sh`, `env.beispiel` (aus diesem Ordner) und
`openexclusa_0.1.0_amd64.oci.tar`. Alles zusammen liegt im Artefakt des CI-Laufs auf `main` (GitHub › Actions › CI › letzter
Lauf › Artifacts › `openexclusa-<commit>`, 30 Tage aufbewahrt): das Abbild in der obersten Ebene, die übrigen Dateien
im Ordner `docker/`.

```sh
docker load -i openexclusa_0.1.0_amd64.oci.tar
docker load -i postgres_16.tar     # ohne Internet; sonst lädt Docker es selbst
```

`postgres_16.tar` auf einem Rechner mit Internet erzeugen: `docker pull postgres:16 && docker save postgres:16 -o postgres_16.tar`.

Unter Windows: `rollen.sh` muss Zeilenenden LF behalten (nicht in einem Editor speichern, der CRLF draus macht).

## 2. Einstellungen

`env.beispiel` als `.env` speichern, vier Passwörter setzen und `OPENEXCLUSA_BASIS_URL` auf die Adresse, unter der
der Rechner im Netz erreichbar ist, z. B. `https://srv-test01.firma.local:8443`. https ist Pflicht; ohne eigenes
Zertifikat erzeugt OpenExclusa beim Start ein selbst signiertes (der Browser warnt, das ist zum Ausprobieren in
Ordnung).

## 3. Starten und ersten Admin anlegen

```sh
docker compose up -d
docker compose ps                       # db gesund, schluessel und migrieren „exited (0)“, openexclusa läuft
```

Ersten Admin anlegen. `-netzfreigabe` ist das Netz der Domänencontroller (ohne sie baut OpenExclusa keine
Verbindung auf):

```sh
docker compose run --rm -T werkzeug einrichten -mandant "Beispiel GmbH" -email admin@firma.example \
  -name "Vorname Nachname" -netzfreigabe 10.0.0.0/8 < kennwort.txt
```

`kennwort.txt` enthält eine Zeile mit mindestens 12 Zeichen; danach löschen. Unter PowerShell:
`Get-Content kennwort.txt | docker compose run --rm -T werkzeug einrichten …`.

Dann im Browser `OPENEXCLUSA_BASIS_URL` öffnen, anmelden, den zweiten Faktor einrichten (Authenticator-App).

## 4. Active Directory anbinden

1. Dienstkonto und Rechte: auf einem Rechner mit RSAT als Domänen-Admin
   ```powershell
   .\rechte-delegieren.ps1 -Dienstkonto svc-exclusa -DienstkontoAnlegen -DienstkontoOU "OU=Dienste,DC=firma,DC=local" `
     -OU "OU=Test,DC=firma,DC=local" -WhatIf
   ```
   Passt die Ausgabe, ohne `-WhatIf` wiederholen. Das Kennwort des neuen Kontos erscheint einmal.
2. Das CA-Zertifikat der Domäne als PEM (Base64) exportieren, z. B. aus `certlm.msc` › Vertrauenswürdige
   Stammzertifizierungsstellen, oder: `certutil -ca.cert ca.cer` und dann `certutil -encode ca.cer ca.pem`.
3. In OpenExclusa: Verwaltung › Verzeichnis › neue LDAPS-Anbindung: `ldaps://dc01.firma.local`, CA einfügen,
   Dienstkonto als DN (`CN=Dienst OpenExclusa,OU=Dienste,DC=firma,DC=local`), Kennwort, Basis-DN `DC=firma,DC=local`.
4. Verwaltung › Active Directory: Anbindung wählen, die Test-OU mit „Ändern“ freigeben, Rechteprüfung ansehen.

## Betrieb

- **Sichern:** `docker compose exec db pg_dump -U postgres -Fc openexclusa > openexclusa.dump` und den Hauptschlüssel
  aus dem Volume `openexclusa_schluessel` (`docker run --rm -v openexclusa_schluessel:/s --entrypoint cat postgres:16 /s/schluessel`),
  getrennt aufbewahren. Ohne Schlüssel lassen sich zweite Faktoren und das Passwort des Dienstkontos nicht mehr lesen.
- **Aktualisieren:** neues Abbild laden, `OPENEXCLUSA_VERSION` in `.env` setzen, `docker compose up -d`. Die Migration
  läuft vor dem Start.
- **Protokoll:** `docker compose logs -f openexclusa`.
- **Prüfen der Audit-Kette:** `docker compose run --rm werkzeug audit-pruefen`.
- **Eigenes Zertifikat:** Dateien in ein Volume legen und `OPENEXCLUSA_ZERTIFIKAT` und
  `OPENEXCLUSA_ZERTIFIKAT_SCHLUESSEL` auf die Pfade im Container setzen, oder einen Reverse Proxy davor.

Geprüft: Abbild, Schlüssel, Migration und Start mit selbst signiertem Zertifikat; `rollen.sh` gegen PostgreSQL 16.
**Ungeprüft:** der vollständige Lauf von `docker compose` mit dem PostgreSQL-Abbild und unter Docker Desktop für Windows.
