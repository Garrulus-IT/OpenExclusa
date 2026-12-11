# Betrieb (Stand 0.12.0)

Eine neue Installation Schritt für Schritt (Paket, Datenbank, Proxy, Sicherung): [installation.md](installation.md).
Hier stehen die Einzelheiten dazu. `openexclusa pruefen` prüft eine Installation mit denselben Einstellungen wie der
Dienst und sagt, was fehlt.

## Datenbank

Drei Rollen: Die Eigentümer-Rolle führt die Migrationen aus und besitzt die Tabellen. Der Server verbindet sich
zweimal: mit einer Rolle in `openexclusa_app` (alles im Namen einer Person, Row-Level Security gilt) und mit einer
Rolle in `openexclusa_dienst` (nur Anmeldung, Sitzungen, Hintergrundläufe; kein Zugriff auf Tabellen). Der Server
verweigert den Start als Eigentümer oder Superuser und wenn eine Rolle zu beiden Gruppen gehört.

```sql
CREATE ROLE openexclusa_app NOLOGIN;
CREATE ROLE openexclusa_owner LOGIN PASSWORD '…';
CREATE ROLE openexclusa_dienst NOLOGIN;
CREATE ROLE openexclusa_server LOGIN PASSWORD '…' IN ROLE openexclusa_app;
CREATE ROLE openexclusa_service LOGIN PASSWORD '…' IN ROLE openexclusa_dienst;
CREATE DATABASE openexclusa OWNER openexclusa_owner;
REVOKE ALL ON DATABASE openexclusa FROM PUBLIC;
GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service;
```

## Einrichten

Verbunden wird ohne Passwort über den Unix-Socket (`peer`) mit einer Zuordnung in `pg_ident.conf`: `svc_openexclusa`
bekommt nur `openexclusa_server`, `root` nur `openexclusa_owner` (Zeilen in [installation.md](installation.md),
Schritt 2). Liegt die Datenbank auf einem anderen Rechner, dann mit Passwort über `hostssl` und `scram-sha-256`.

```sh
export OPENEXCLUSA_DB_EIGENTUEMER="host=/run/postgresql user=openexclusa_owner dbname=openexclusa"
openexclusa migrieren
openexclusa einrichten -mandant "Beispiel GmbH" -email admin@example.com -name "Alex Admin"
openexclusa schluessel > /etc/openexclusa/schluessel   # 0600, svc_openexclusa; das Debian-Paket legt ihn an
openexclusa betreiber -email admin@example.com          # optional: Betreiber der Installation
```


## Starten

```sh
export OPENEXCLUSA_DB="host=/run/postgresql user=openexclusa_server dbname=openexclusa"
openexclusa starten -basis-url https://exclusa.example.com -adresse 127.0.0.1:8080 -schluessel /etc/openexclusa/schluessel
```

Ohne `-zertifikat` spricht der Server HTTP und gehört hinter einen Reverse Proxy mit HTTPS
(`-vertraute-proxies 127.0.0.1/32`). Mit `-zertifikat` und `-zertifikat-schluessel` spricht er selbst HTTPS.
Das Debian-Paket bringt `openexclusa.service` mit; Startoptionen kommen dann aus `/etc/openexclusa/openexclusa.env`
(`OPENEXCLUSA_DB`, `OPENEXCLUSA_BASIS_URL`, `OPENEXCLUSA_ADRESSE`, `OPENEXCLUSA_SCHLUESSEL`,
`OPENEXCLUSA_VERTRAUTE_PROXIES`).

Beispiel (Eigentümer `root`, Gruppe `svc_openexclusa`, Rechte 0640; Werte ohne Anführungszeichen, systemd liest sie
bis zum Zeilenende):

```sh
OPENEXCLUSA_DB=host=/run/postgresql user=openexclusa_server dbname=openexclusa
OPENEXCLUSA_DB_DIENST=host=/run/postgresql user=openexclusa_service dbname=openexclusa
OPENEXCLUSA_BASIS_URL=https://exclusa.example.com
OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32
```

Danach `systemctl enable --now openexclusa`.
Entfernen (auch `apt purge`) lässt Datenbank, `/etc/openexclusa` und `/var/lib/openexclusa` stehen.

**Unter einem Unterpfad:** Mit einem Pfad in der Basis-Adresse, etwa `OPENEXCLUSA_BASIS_URL=https://firma.example/exclusa`,
läuft OpenExclusa unter `/exclusa/` neben anderen Seiten desselben Webservers. Der Reverse Proxy reicht den Pfad unverändert
weiter (nicht abschneiden), bei nginx `location /exclusa/ { proxy_pass http://127.0.0.1:8080; }`, bei Caddy
`handle /exclusa/* { reverse_proxy 127.0.0.1:8080 }`. Cookies gelten dann nur unter `/exclusa/` und heißen `__Secure-…`
statt `__Host-…`. Erlaubt sind Buchstaben, Ziffern, `-` und `_`, auch mehrere Ebenen (`/intern/exclusa`).
**Sicherheit:** Unter einem Unterpfad teilt sich OpenExclusa den Ursprung (Schema und Host) mit allem anderen auf
diesem Host. Ein Skript, das eine andere Anwendung dort ausliefert, könnte im Namen angemeldeter Personen auf
OpenExclusa zugreifen; der Pfad der Cookies schützt davor nicht. Deshalb nur neben Seiten, denen du vertraust (etwa einer
statischen Website). Eine eigene (Sub-)Domain trennt sauber. Strict-Transport-Security setzt OpenExclusa unter einem
Unterpfad nicht selbst, das gehört dann in den Webserver davor.

Beim ersten Anmelden richten Admins den zweiten Faktor ein. Im zweiten Schritt sind je Anmeldung fünf falsche Codes
erlaubt, danach ist das Passwort neu nötig; viele Absenderadressen oder gleichzeitige Versuche ändern daran nichts.
Sperren nach Fehlversuchen hebt `openexclusa entsperren -email …` auf, einen verlorenen zweiten Faktor setzt
`openexclusa zweifaktor-zuruecksetzen` zurück. `openexclusa audit-pruefen` prüft die Hash-Kette des Audit-Logs.

## Sichern und Zurückspielen

Zwei Teile gehören zusammen: die **Datenbank** und der **Hauptschlüssel** (`/etc/openexclusa/schluessel`). Ohne den Schlüssel lassen sich die zweiten Faktoren nicht
mehr entschlüsseln; niemand mit Authenticator-App kann sich dann anmelden (`openexclusa zweifaktor-zuruecksetzen`
hilft, verlangt aber neues Einrichten für alle). Den Schlüssel getrennt von der Sicherung der Datenbank aufbewahren.

```sh
# sichern (Dienst darf weiterlaufen)
pg_dump -d "$OPENEXCLUSA_DB_EIGENTUEMER" -Fc -f openexclusa.dump
cp /etc/openexclusa/schluessel schluessel        # getrennt ablegen

# zurückspielen (neuer Rechner: Rollen und leere Datenbank wie unter „Datenbank“ anlegen)
systemctl stop openexclusa
pg_restore -d "$OPENEXCLUSA_DB_EIGENTUEMER" --exit-on-error openexclusa.dump
install -m 0600 -o svc_openexclusa -g svc_openexclusa schluessel /etc/openexclusa/schluessel
openexclusa migrieren && openexclusa audit-pruefen
systemctl start openexclusa
sudo -u svc_openexclusa openexclusa pruefen
```

Die Passwörter der Dienstkonten, des Mail-Servers und die zweiten Faktoren liegen verschlüsselt in der Datenbank und
lassen sich nur mit dem Hauptschlüssel wieder öffnen. Signaturen der Anker der Audit-Kette prüft nur, wer den Schlüssel
hat: `openexclusa audit-pruefen -anker audit-anker-<nummer>.json -schluessel /etc/openexclusa/schluessel`.

Geprobt mit `tools/probe/installation.sh` (Sichern unter 0.1.0, Update auf 0.9.0, Zurückspielen genau mit den Befehlen
oben, migrieren, Audit-Kette prüfen). Die Probe läuft ohne Internet auf einer Wegwerf-Maschine mit PostgreSQL; sie
verändert das System und gehört nie auf einen echten Server.

## Anmeldung über das Verzeichnis (LDAPS) und Firmen-Login (OIDC)

Admins eines Mandanten binden unter Verwaltung → Verzeichnis ein Active Directory (LDAPS oder LDAP mit StartTLS)
oder einen Identity Provider (OIDC: Keycloak, ADFS, Entra ID) an. Eine Gruppe ergibt im Teilbaum des Mandanten
eine Rolle am Mandanten (Admin, Verwalter, Leser). Konten
entstehen beim ersten Anmelden, wenn mindestens eine Gruppe passt; stündlich gleicht der Server Rechte, Namen und
Sperren ab (nur LDAP). Zuweisungen aus dem Verzeichnis lassen sich nicht von Hand ändern.

Der Betreiber legt unter Verwaltung → Installation die **Netzfreigabe** fest: Nur in diese Netze baut der Server
Verbindungen zu Verzeichnis und Identity Provider auf (ohne Eintrag keine). Domänen und NetBIOS-Namen von
Untermandanten gelten erst, wenn der Betreiber sie unter „Anträge auf Anmeldedomänen“ freigibt.

Für OIDC trägt man beim Identity Provider die Rückkehr-Adresse `https://<basis-url>/api/v1/sitzung/sso/rueckkehr` (mit einem Basis-Pfad also `https://firma.example/exclusa/api/v1/sitzung/sso/rueckkehr`)
ein (Authorization Code mit PKCE, vertraulicher Client).

## Kontenverwaltung im Active Directory

- **Dienstkonto:** ein eigenes Konto nur für OpenExclusa, nie Domänen-Admin, Konten-Operatoren oder eine andere
  privilegierte Gruppe. Ist es doch Mitglied, sperrt OpenExclusa jede Änderung und sagt das in der Rechteprüfung.
- **Rechte delegieren:** `tools/ad/rechte-delegieren.ps1` auf einem Rechner mit RSAT (Modul ActiveDirectory), als
  Domänen-Admin, einmal je OU. Probe mit `-WhatIf`, Anzeige ohne Änderung mit `-Pruefen`, Rücknahme mit `-Entfernen`.
  Die Rechte setzt das Skript über die festen GUIDs des Schemas, also auch auf deutschsprachigen Domänencontrollern.
- **Netzfreigabe:** Der Server baut Verbindungen nur in freigegebene Netze auf. Beim Einrichten
  `-netzfreigabe 10.0.0.0/8` (Netz der Domänencontroller) angeben oder später als Betreiber unter Verwaltung ›
  Installation.
- **Anbindung:** Verwaltung › Verzeichnis: LDAPS-Anbindung (`ldaps://dc1.firma.example`, CA-Zertifikat der Domäne
  als PEM, Dienstkonto, Basis-DN). Dann Verwaltung › Active Directory: Anbindung wählen, OUs freigeben (Lesen oder
  Ändern), Rechteprüfung ansehen.
- **Freigaben** hängen an der objectGUID der OU. Gelesen wird nur darin, geändert nur mit „Ändern“, nur von Verwaltern
  und Admins des Mandanten, nie an geschützten Konten (adminCount, privilegierte Gruppen auch verschachtelt, Dienstkonten,
  Delegierung, Replikationsrecht, Gruppen mit Rechten in OpenExclusa, Schutzliste, das Dienstkonto selbst; siehe
  Handbuch, „Was der Schutz erkennt und was nicht“). Jede Änderung steht im Audit-Log des Mandanten, auch fehlgeschlagene.
- **Kennwörter** sieht nur, wer sie gerade setzt, einmal; gespeichert wird keins.

## Update auf 0.12.0 (Import)

- Neue Migration 0020 (ergänzt nur: Kennungen für Einheiten, gemerkte Spaltenzuordnung, Prüfsummen der letzten 50
  Importe, neue Fassung der Funktion zum Anlegen einer Mitteilung); vorher sichern (unter Docker geschieht das von
  selbst). Mitteilungen und Anträge von vorher bleiben, wie sie sind.
- Importieren darf, wer die Maske benutzen darf (HR, Verwalter, Admins). Eine neue Rolle gibt es nicht.
- Die Datei eines Imports wird nicht abgelegt: nicht in der Datenbank, nicht im Protokoll des Servers, nicht in der
  Sicherung. Hinter einem Reverse Proxy muss eine Anfrage bis 2 MB durchgehen (Datei bis 1 MB, im Text der Anfrage
  verpackt).
- **Nach dem Update ansehen:** Mitteilungen › „Kennungen für Einheiten“ (was HR in seinen Listen für eine Einheit
  schreibt), dann mit der Vorlage aus „Aus Datei“ eine Probe-Datei importieren.
- Wer von 0.10.0 kommt: zuerst den Abschnitt „Update auf 0.11.0“ lesen (Sicherheitskorrektur).

## Update auf 0.11.0 (Schutz)

Sicherheitskorrektur; das Update von 0.10.0 und älter wird dringend empfohlen.

- Neue Migration 0019 (ergänzt nur: Schutzliste, Mail-Domänen); vorher sichern (unter Docker geschieht das von
  selbst). Die Migrationen 0001 bis 0018 sind unverändert.
- **Die neuen Regeln gelten sofort.** Gruppen, die in OpenExclusa eine Rolle vergeben, werden nicht mehr vergeben
  und nicht entfernt; ihre Mitglieder sind geschützt. Dazu kommen Dienstkonten (SPN), Konten mit Delegierung,
  weitere Gruppen und das Replikationsrecht (Handbuch, „Was der Schutz erkennt und was nicht“).
- **Was schon wartete:** Vier-Augen-Anfragen, geplante Wechsel und angenommene Anträge, die nach den neuen Regeln
  nicht mehr erlaubt sind, scheitern beim Ausführen ganz, mit Meldung und Audit-Eintrag (`ad.vier_augen.fehler`,
  `ad.konto.fehlgeschlagen.*`). Nichts davon wird still verworfen; bitte nach dem Update unter „Heute“ und im
  Audit-Log nachsehen und neu beantragen, was weiter gebraucht wird.
- **Vorlagen und Katalog** mit einer Gruppe, die jetzt geschützt ist, bleiben gespeichert; das Anwenden scheitert
  mit Meldung. Vorlagen mit einer UPN-Endung, die das Verzeichnis nicht kennt, sind unter Verwaltung › Active
  Directory gekennzeichnet.
- **Mail-Domänen:** Vorgabe sind die freigegebenen Anmeldedomänen jeder LDAP-Anbindung. Schreibt das Haus Adressen
  aus weiteren Domänen an Konten, unter Verwaltung › Active Directory › „Anmeldenamen und Mail-Adressen“ eintragen;
  sonst lehnt OpenExclusa solche Adressen ab.
- **Nach dem Update ansehen:** Verwaltung › Active Directory › Schutz (Trefferzahlen je Merkmal, Schutzliste für
  eigene Admin-Gruppen und Dienstkonten), die Rechteprüfung (neuer Punkt zum Replikationsrecht) und die Freigaben
  (Warnung, falls `CN=Users` oder `CN=Builtin` zum Ändern freigegeben ist; bestehende Freigaben bleiben).
- Das Dienstkonto braucht kein neues Recht. Es liest dafür die Konfiguration des Verzeichnisses und die
  Zugriffsliste des Domänenkopfs, was authentifizierte Konten im AD üblicherweise dürfen; wenn nicht, steht das in
  der Rechteprüfung.
- Unabhängig von der Version: Rollengruppen, Dienstkonten und Admin-Gruppen in keine freigegebene OU legen.

## Update auf 0.10.0 (Eintrittsmeldung)

- Neue Migrationen 0016 bis 0018; vorher sichern (unter Docker geschieht das von selbst).
- **Offene Eintritte** aus der Zeit vor 0.10.0 muss die IT einmal **annehmen**, bevor „Konto anlegen“ erscheint.
- Die **Löschfrist** gilt auch für alte Anträge: 12 Monate nach Abschluss verlieren sie Namen und Freitexte (unter
  Mitteilungen › Einstellungen änderbar). Nummer, Zustand und Konto-ID bleiben, der Nachweis liegt im Protokoll.
- Neue Rolle **HR**: einer Gruppe im Verzeichnis oder Konten unter Verwaltung › Konten zuordnen.
- Neue Hintergrundläufe (stündlich): Fristen der Leitungen (Erinnerung, Weitergabe) und Löschfrist der Mitteilungen.

## Container

Jede Ausgabe enthält ein Container-Abbild `openexclusa_<version>_<arch>.oci.tar` (OCI, ohne Betriebssystem, nur das
statische Programm; läuft als Konto 65532). Es steht in `SHA256SUMS` und ist mit signiert. Die feste Version steht im
Namen; `latest` gibt es nicht.

**Der Weg für den Betrieb ist `deploy/docker/compose.yaml`** mit eigener PostgreSQL, Einrichtung im Browser und
Sicherung im Browser; Anleitung in [`deploy/docker/LIESMICH.md`](../deploy/docker/LIESMICH.md). Der Befehl im Abbild
ist dann `openexclusa container`: Geheimnisse aus `/geheim/app`, Sicherung vor dem Update anfordern und abwarten,
migrieren, Einmal-Link ins Log, Server auf Port 8443 (eigenes HTTPS) bzw. 8080 (hinter einem Reverse Proxy). Die
Sicherung läuft im Datenbank-Container (`deploy/docker/db/sicherung.sh`); beide sprechen nur über die Tabellen
`container_sicherung` und `container_sicherung_lauf` (Migration 0015).

Wer eine vorhandene PostgreSQL außerhalb nutzt, startet das Abbild mit `starten` wie unter systemd:

```sh
docker load -i openexclusa_0.12.0_amd64.oci.tar
docker run --rm localhost/openexclusa:0.12.0 schluessel > schluessel
chown 65532:65532 schluessel && chmod 400 schluessel
docker run --rm -e OPENEXCLUSA_DB_EIGENTUEMER='host=db.example.com user=openexclusa_owner password=… dbname=openexclusa sslmode=verify-full' \
  localhost/openexclusa:0.12.0 migrieren
docker run -d --name openexclusa --read-only --cap-drop ALL --security-opt no-new-privileges -p 127.0.0.1:8080:8080 \
  -v "$PWD/schluessel:/etc/openexclusa/schluessel:ro" \
  -e OPENEXCLUSA_DB='host=db.example.com user=openexclusa_server password=… dbname=openexclusa sslmode=verify-full' \
  -e OPENEXCLUSA_DB_DIENST='host=db.example.com user=openexclusa_service password=… dbname=openexclusa sslmode=verify-full' \
  -e OPENEXCLUSA_BASIS_URL=https://exclusa.example.com -e OPENEXCLUSA_ADRESSE=:8080 -e OPENEXCLUSA_VERTRAUTE_PROXIES=10.88.0.0/16 \
  localhost/openexclusa:0.12.0 starten
```

Im Container geht `peer` nicht; die Rollen brauchen Passwörter und `hostssl … scram-sha-256` (installation.md,
„Datenbank auf einem anderen Rechner“). Geprobt mit `tools/probe/container.sh` (dieser Weg) und
`tools/probe/docker.sh` (Compose: Einrichtung, Sichern, Zurückspielen, Update).

## Pakete prüfen und aktualisieren ohne Internet

Jede Ausgabe hat `SHA256SUMS` und `SHA256SUMS.sig` (Ed25519). Vor dem Installieren auf dem Server:

```sh
openexclusa paket-pruefen -paket ./openexclusa_0.9.0_amd64.deb
```

Der Befehl prüft die Signatur mit den eingebauten öffentlichen Schlüsseln von Garrulus IT, die Prüfsumme des Pakets
und dass die Version neuer ist als die laufende; er ändert nichts. Danach wie in installation.md, „Aktualisieren“.
Eingebaut sind seit 0.10.0 die Schlüssel von Garrulus IT, dieselben wie bei OpenWacht: `b7ba49cf02e0fb6d` (aktiv)
und `dbeb1adf2c56942f` (Reserve). Signiert ist die Zeile `openexclusa-sha256sums v1` und danach `SHA256SUMS`; eine
Signatur für ein anderes Produkt gilt hier also nicht. Zum Ausprobieren gibt es `-schluessel <datei>`. Ein Schlüssel
aus derselben Quelle wie das Paket beweist nichts; `-schluessel` ist nur für Proben gedacht.

Grenzen der Prüfung: Bei der **Erstinstallation** gibt es noch kein vertrautes Programm; dann die Prüfsumme des
Pakets mit einer zweiten Quelle vergleichen (z. B. der Download-Seite über einen anderen Weg). Verglichen wird mit der
Version des prüfenden Programms, also das Paket mit dem installierten Programm prüfen. Das Paket in einem Ordner
ablegen, in den nur root schreiben darf, damit es zwischen Prüfung und Installation niemand austauscht.

Signieren (nur auf dem Rechner mit dem privaten Schlüssel, ohne Netz, nie im Repository). Der Schlüssel darf PEM
(PKCS#8) sein oder eine Zeile Base64 bzw. Hex mit 32 Byte (Seed) oder 64 Byte. Zuerst prüfen, ob es der richtige ist:

```sh
go run ./tools/build -schluessel-zeigen -signatur-schluessel /pfad/zum/schluessel    # erwartet b7ba49cf02e0fb6d, „ja“
go run ./tools/build -signatur-schluessel /pfad/zum/schluessel                       # bauen und signieren
go run ./tools/build -nur-signieren dist -signatur-schluessel /pfad/zum/schluessel   # oder: fertigen Bau (CI-Artefakt) signieren
```

Ein Schlüssel, der nicht in `internal/update/schluessel.pub` steht, wird abgelehnt (`-fremder-schluessel` nur für
Proben). Neue Schlüssel als Zeile `ed25519:<base64>  # Kommentar` dort eintragen.
Ein Schlüsselwechsel: neuen Schlüssel zusätzlich eintragen, eine Version ausliefern, danach den alten entfernen.
