# OpenExclusa

Benutzerverwaltung im Active Directory für den First Level, zum Selbstbetreiben: Konten suchen, entsperren,
Kennwort setzen, deaktivieren und wieder aktivieren, neue Konten anlegen, alles nur in freigegebenen
Organisationseinheiten und mit einem Dienstkonto, das nachweislich nur darf, was es braucht. Ein Programm,
PostgreSQL, ein Browser; läuft ohne Internet, auf Deutsch und Englisch, hell und dunkel.

Der Name kommt vom lateinischen *exclusa*, dem Ursprung des Worts „Schleuse“: ein kontrollierter Durchgang für Ein-
und Austritte.

Lizenz: GNU AGPL v3 (`AGPL-3.0-only`). Stand: **0.12.0**.

**0.11.0 war eine Sicherheitskorrektur. Das Update von 0.10.0 und älter wird dringend empfohlen**, siehe
[Versionshinweise 0.11.0](#versionshinweise-0110).

Installation: mit Docker [`deploy/docker/LIESMICH.md`](deploy/docker/LIESMICH.md), als Debian-Paket
[`docs/installation.md`](docs/installation.md). Betrieb: [`docs/betrieb.md`](docs/betrieb.md). Handbuch:
[`docs/handbuch.md`](docs/handbuch.md) (als HTML: `docs/handbuch.html`), englisch [`docs/handbook.md`](docs/handbook.md)
(`docs/handbook.html`). Klick-Demo im Browser: [`demo/LIESMICH.md`](demo/LIESMICH.md).

## Versionshinweise 0.12.0

- **Eintrittsmeldungen aus einer Datei:** CSV mit Spaltenzuordnung und Vorschau je Zeile (Mitteilungen › Aus
  Datei). Jede Zeile wird wie eine Eingabe in der Maske geprüft und angelegt; die Datei wird nicht gespeichert.
- **Kennungen für Einheiten:** was HR in seinen Listen schreibt (etwa eine Kostenstelle), führt zur Einheit.
- **Text einfügen:** Zeilen „Feld: Wert“ aus einer Mail füllen die Maske vor.
- **Weiterleiten an eine Person:** im Vorgang und bei „Zu klären: keine Leitung“, an ein Konto mit Rolle im
  Mandanten.

Migration 0020 ergänzt nur. Einzelheiten: Handbuch, Abschnitt „Eintrittsmeldung“, und
[`docs/betrieb.md`](docs/betrieb.md), „Update auf 0.12.0“.

## Versionshinweise 0.11.0

Sicherheitskorrektur, Update von 0.10.0 dringend empfohlen. Keine neuen Funktionen außer dem Schutz.

- **Rollengruppen sind geschützt:** Gruppen, die in OpenExclusa eine Rolle vergeben, und was verschachtelt in ihnen
  liegt, werden nicht mehr vergeben und nicht entfernt. Ihre Mitglieder gelten als geschützt, auch wenn sie sich noch
  nie angemeldet haben.
- **Eine Stelle entscheidet:** Ob ein Konto geändert und eine Gruppe vergeben oder entfernt werden darf, prüft
  OpenExclusa unmittelbar vor jedem Schreiben ins Verzeichnis, für jeden Weg (Anlegen, Pflege, Vorlagen, Katalog,
  Wechsel, Austritt, geplante Vorgänge, Ausführung nach Vier-Augen-Freigabe).
- **Schutzliste je Anbindung** (Verwaltung › Active Directory › Schutz): Gruppen, Konten und Organisationseinheiten,
  die OpenExclusa nicht anfasst. Untermandanten erben und können nur ergänzen.
- **Mehr wird von selbst erkannt:** Dienstkonten (SPN), Konten mit Delegierung, Hyper-V-Administratoren, DnsAdmins,
  Exchange-Gruppen, Replikationsrecht an der Domäne.
- **Freigaben:** Vorschau auf Geschütztes in der OU; `CN=Users` und `CN=Builtin` zum Ändern nur nach bestätigter
  Warnung.
- **Entfernen** aus „Protected Users“ ist gesperrt.
- **UPN-Endungen** nur, wie das Verzeichnis sie kennt; **Mail-Adressen** nur aus den Mail-Domänen der Anbindung.

Beim Update (Migration 0019, ergänzt nur) gelten die Regeln sofort. Wartende Vier-Augen-Anfragen, geplante Wechsel
und angenommene Anträge, die jetzt nicht mehr erlaubt sind, scheitern beim Ausführen mit Meldung und Audit-Eintrag.
Einzelheiten: [`docs/betrieb.md`](docs/betrieb.md), Abschnitt „Update auf 0.11.0“, und das Handbuch, Abschnitt „Was
der Schutz erkennt und was nicht“. Empfehlung unabhängig von der Version: Rollengruppen, Dienstkonten und
Admin-Gruppen in keine freigegebene OU legen.

## Was 0.12.0 kann

- **Import (neu in 0.12.0):** Eintrittsmeldungen aus einer CSV-Datei, Kennungen für Einheiten, „Text einfügen“ in
  der Maske, Weiterleiten an eine Person; siehe Versionshinweise.
- **Schutz (seit 0.11.0):** siehe Versionshinweise; Seite Verwaltung › Active Directory › Schutz mit Schutzliste,
  Suche im Verzeichnis und der Liste dessen, was OpenExclusa von selbst erkennt, mit Trefferzahl je Merkmal.

- **Eintrittsmeldung (seit 0.10.0):** HR (neue Rolle) erfasst einen Eintritt; OpenExclusa ordnet
  ihn über die Struktur der zuständigen Leitung zu und schickt ihr eine Mail mit Link. Die Leitung kreuzt in einem
  vorausgefüllten Formular die **wählbaren Berechtigungen ihrer Einheit** an (Katalog je Einheit, Funktionspostfächer
  mit Einheit) und nennt Sonderwünsche. Die IT entscheidet je Position, fragt zurück, nimmt ausdrücklich an oder lehnt
  ab; erst dann gibt es das Konto. Stapel „zu klären“ (Einheit unbekannt, keine Leitung, Dublette), Fristen mit
  Erinnerung und Weitergabe nach oben, Verlauf, Löschfrist, alles im Audit-Log und im Eintrittsprotokoll.

- **Eintritt melden mit Häkchen (seit 0.10.0):** Die Leitung kreuzt die Berechtigungen und Funktionspostfächer
  ihrer Einheit an; „Rechte wie bei“ schlägt beim Tippen Konten aus den eigenen Einheiten vor.
- **Konten** in freigegebenen OUs suchen und ansehen; **entsperren, Kennwort setzen** (eigenes oder Vorschlag aus drei
  Wörtern, einmal angezeigt), **deaktivieren, aktivieren**; Angaben, Ablaufdatum und Gruppen pflegen; Verlauf je
  Konto, Export als CSV. Geändert wird nur das eine Attribut.
- **Neues Konto** mit wirksamer Vorlage der OU, Anmeldename nach **Namensregel** mit Nummernkreis, „Gruppen wie
  Kollege“, Abgleich mit dem Antrag (nur die Abweichungen von der Vorlage).
- **Organisation mit Stichtag:** Vorlagen je OU mit Vererbung und „gültig ab“, **Leitungen** je Einheit.
- **Lebenszyklus:** **Wechsel** zwischen OUs mit Gruppenabgleich, **Austritt** sofort oder zum Tag (der
  Hintergrundlauf erledigt den Rest am Tag, mit Audit-Eintrag), geplante Vorgänge abbrechen.
- **Anträge der Vorgesetzten:** Eintritt, Austritt, Änderung; Verwalter legen das Konto aus dem Antrag an.
  **Konten ohne Antrag** fallen auf, mit der zuständigen Leitung.
- **Mail über SMTP:** neue Anträge an die Verwalter, Erledigung oder Ablehnung an den Antragsteller, Anmeldename an
  die neue Person oder die Vorgesetzten (nie ein Kennwort); Vorlagen Deutsch und Englisch, Testmail, Postausgang mit
  Wiederholung.
- **Dienstleister-Aufträge** per Mail bei Eintritt, Austritt und Wechsel (Storno beim Abbruch), zum Abhaken;
  **Funktionspostfächer** als Zugriff über AD-Gruppen (ohne Exchange-Zugriff).
- **Protokolle** zu Eintritt, Wechsel und Austritt als PDF (mit Prüfsumme), durchsuchbar und im Konto; Ablage im
  **DMS** über die DMS-App-API (Kategorie und Eigenschaften zuordenbar) und **Ticket in OpenPforte**,
  alles im Browser einstellbar, mit Wiederholung bei Fehlern. Gegen ein echtes DMS noch ungeprüft.
- **Personenakte** im Konto (nur Admins und Verwalter, jedes Öffnen im Audit-Log): Geräte aus **OpenInventar**,
  Tickets mit Bezug auf die Person aus **OpenPforte**, Anleitungen aus **OpenChronik**, live über die objectGUID; offene
  Geräte im Austrittsprotokoll; Löschfrist für Protokolle. Gegen echte Installationen noch ungeprüft.
- **Sicherheit:** **Vier-Augen** für einstellbare Aktionen (die zweite Person sieht alle Angaben), **Drosselung**
  schreibender Aktionen, Vorgaben von oben nur verschärfbar; **Anker der Audit-Kette** zum Ablegen außerhalb, mit
  Prüfsumme und Signatur.
- **Erscheinungsbild** je Mandant und als Vorgabe der Installation mit sperrbaren Feldern: Name, Logo, Farben,
  Schrift (auch eigene), Siegel, Hinweis und Bild der Anmeldeseite, Favicon, Fußzeile, Name in Mails; im Feinschliff
  **jeder Wert einzeln** (alle Farben hell und dunkel, Schriftgrößen, Abstände, Rundungen). Der Server rechnet die
  Farben und lehnt zu wenig Kontrast oder verwechselbare Zustände ab; kein freies CSS; die letzten zehn Fassungen
  sind zurückholbar.
- **Installation wie bei OpenWacht:** `apt install` richtet alles ein, Einrichtung im Browser per Einmal-Link, HTTPS
  durch OpenExclusa (eigene Wurzel mit Selbsterneuerung oder eigenes Zertifikat); danach **alle Einstellungen im
  Browser**, auch die Betriebsart hinter einem Reverse Proxy; Offline-Paket für Server ohne Internet.
- **Geschützte Konten** fasst OpenExclusa nie an: adminCount=1, Administrator, krbtgt, Mitglieder privilegierter
  Gruppen (auch verschachtelt), das Dienstkonto selbst.
- **Rechteprüfung des Dienstkontos** und **Skript zum Delegieren** der Rechte
  ([`tools/ad/rechte-delegieren.ps1`](tools/ad/rechte-delegieren.ps1)).
- **Rollen** je Mandant: Admin, Verwalter (First Level), Leser, Antragsteller; Anmeldung mit Passwort und zweitem
  Faktor, über das Verzeichnis (LDAPS) oder Firmen-Login (OIDC). **Audit-Log** mit Hash-Kette.
- **Docker für sich allein (0.9.1):** eine `compose.yaml` mit eigener PostgreSQL; Passwörter und Hauptschlüssel
  erzeugt der Datenbank-Container selbst (Dateien mit Rechten 0400), Einrichtung per Einmal-Link aus dem Log,
  **Sicherung im Browser** (Zeitplan, Aufbewahrung, mit oder ohne Schlüssel, „Jetzt sichern“), automatische Sicherung
  vor jedem Update, Zurückspielen mit einem Befehl, Offline-Paket mit Abbildern und Docker-Paketen für Debian 13.
- **Auslieferung:** Container-Abbild (OCI), Docker Compose, Debian-Paket (mit Handbuch als HTML), signierte
  Prüfsummen, reproduzierbarer Bau, Stückliste (CycloneDX), Klick-Demo (echter Server als WebAssembly mit einem
  Beispiel-AD im Speicher).

## Nicht in 0.12.0

Eintrittsmeldungen kommen über die Maske oder aus einer CSV-Datei: kein Abruf aus einem Postfach (geplant für
0.13), keine Schnittstelle für das DMS oder die Personalsoftware, keine Excel-Dateien (`.xlsx`). Zustimmung fremder Einheiten nur als Vermerk der IT;
Vertretung pflegt der Admin; „Leitung aus dem Verzeichnis aufnehmen“ fehlt.

Postfächer in Exchange selbst anlegen (OpenExclusa vergibt nur Zugriff über Gruppen und beauftragt den Dienstleister).
Die Rechteprüfung kann das erweiterte Recht „Kennwort zurücksetzen“ nicht ablesen; es zeigt sich beim ersten
Zurücksetzen.

Der Schutz erkennt nicht alles von selbst: Rechte über einzelne Einträge in Zugriffslisten (außer der Replikation),
eigene Admin-Gruppen des Hauses und umbenannte Gruppen ohne feste Kennung gehören auf die Schutzliste (Handbuch,
Abschnitt „Was der Schutz erkennt und was nicht“).

## Geprüft

- Go: Einheiten- und Datenbanktests (`go test ./...` mit `OPENEXCLUSA_TEST_DSN`).
- Gegen ein echtes AD (Samba 4 als Domänencontroller, LDAPS; Testdaten mit `tools/testad/einrichten.sh`) mit
  `OPENEXCLUSA_TEST_AD`: Suche, Schutz, alle Änderungen, Wechsel, geplante Vorgänge, Vier-Augen, Drosselung,
  Aufträge, Mail, über die API mit allen Rollen und dem Audit-Log. **Gegen ein Windows-AD ungeprüft.**
- Oberfläche im Browser (Chrome) hell und dunkel, 1360 und 390 px, ohne Querscrollen, mit axe; auch gegen die
  Klick-Demo. **Firefox, Safari und Edge ungeprüft.**
- Eintrittsmeldung (0.10.0): Datenbank- und API-Tests mit PostgreSQL 16 (Übergänge, Rechte je Rolle, Mandanten,
  Dubletten, Fristen, Löschfrist, Mails), ganzer Weg im Browser gegen die Klick-Demo (HR erfasst, Leitung
  reicht ein, Rückfrage, Annahme mit Streichung, Konto angelegt, Protokoll), axe als Admin, HR und Leitung.
  **Ungeprüft:** Windows-AD, echter Mail-Server, Link aus Webmail, Samba-Tests der neuen Wege.
- Neuinstallation mit Einrichtung über die Schnittstelle der Browser-Einrichtung (eigene Wurzel, Abruf mit
  Zertifikatsprüfung), Update von 0.1.0 auf 0.9.0 und Sichern/Zurückspielen mit `tools/probe/installation.sh`
  (Ubuntu 24.04, PostgreSQL 16, ohne systemd), Paket mit Probe-Schlüssel signiert und geprüft. **Mit systemd (Socket
  auf Port 443), Debian 13 und das Offline-Paket ungeprüft.**
- Mail gegen einen Test-Server in den Go-Tests; **gegen einen echten Mail-Server ungeprüft.**
- Container-Abbild: Schlüssel, Migration, Start mit selbst signiertem Zertifikat. Docker Compose mit dem
  PostgreSQL-Abbild: **ungeprüft** (das Abbild war in der Bauumgebung nicht ladbar); das Skript für die Rollen ist
  gegen PostgreSQL 16 geprüft.
- `tools/ad/rechte-delegieren.ps1`: GUIDs gegen das Schema geprüft, das Skript selbst **ungeprüft** (kein Windows
  in der Bauumgebung). Erst mit `-WhatIf` laufen lassen.

## Entwickeln

```sh
cd web && npm ci && npm run build && cd ..        # Oberfläche nach internal/webui/dist
go build ./cmd/openexclusa
export OPENEXCLUSA_TEST_DSN="host=127.0.0.1 user=postgres password=… dbname=postgres sslmode=disable"
go test ./...
# gegen ein AD (Test-OU mit Testdaten, siehe internal/ad/ad_test.go):
export OPENEXCLUSA_TEST_AD="ldaps://dc|CN=Dienst,…|Kennwort|DC=…|OU=Test,…" OPENEXCLUSA_TEST_AD_CA="$(cat ca.pem)"
go run ./tools/build                                # Pakete und Abbild nach dist/
```

| Ort | Inhalt |
| --- | --- |
| `cmd/openexclusa` | Programm: Server und Befehle (migrieren, einrichten, schluessel, pruefen …) |
| `internal/ad` | Lesen und Ändern im AD, Schutz, Rechteprüfung |
| `internal/server` | API, Anmeldung, Rollen, Freigaben (`ad.go`), Mail, Erscheinungsbild, Lebenszyklus, Sicherheit |
| Modul `github.com/garrulus-it/erscheinungsbild` | Farbrechnung, Prüfung und Format des Erscheinungsbilds, Logo (gemeinsam mit der Familie, einkompiliert) |
| `internal/demoad` | Beispiel-AD im Speicher für die Klick-Demo |
| `internal/db/migrations` | Schema mit Row-Level Security |
| `web/src` | Oberfläche (React, TypeScript); Kontenverwaltung in `Verzeichnis.tsx` |
| `deploy/docker` | Docker Compose mit PostgreSQL |
| `tools/ad` | PowerShell-Skript zum Delegieren der Rechte |
| `tools/build` | reproduzierbarer Bau: Programme, Debian-Pakete, OCI-Abbild, Prüfsummen |
| `tools/handbuch` | Handbuch als HTML aus dem Markdown |
| `tools/probe` | Probe von Installation, Update und Zurückspielen |
| `tools/testad` | Samba-AD mit Testdaten für die Tests |
| `demo` | Klick-Demo (Bau, Service Worker, Tests) |
