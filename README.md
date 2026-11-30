# OpenExclusa

Benutzerverwaltung im Active Directory für den First Level, zum Selbstbetreiben: Konten suchen, entsperren,
Kennwort setzen, deaktivieren und wieder aktivieren, neue Konten anlegen, alles nur in freigegebenen
Organisationseinheiten und mit einem Dienstkonto, das nachweislich nur darf, was es braucht. Ein Programm,
PostgreSQL, ein Browser; läuft ohne Internet, auf Deutsch und Englisch, hell und dunkel.

Der Name kommt vom lateinischen *exclusa*, dem Ursprung des Worts „Schleuse“: ein kontrollierter Durchgang für Ein-
und Austritte.

Lizenz: GNU AGPL v3 (`AGPL-3.0-only`). Stand: **0.1.0**, erste Fassung zum Ausprobieren.

Installation: mit Docker [`deploy/docker/LIESMICH.md`](deploy/docker/LIESMICH.md), als Debian-Paket
[`docs/installation.md`](docs/installation.md). Betrieb: [`docs/betrieb.md`](docs/betrieb.md). Handbuch:
[`docs/handbuch.md`](docs/handbuch.md).

## Was 0.1.0 kann

- **Konten** in freigegebenen OUs suchen (Name, Anmeldename, Adresse; nur gesperrte, nur deaktivierte) und ansehen:
  Zustand, OU, Kennwort gesetzt oder Wechsel verlangt, letzte Anmeldung, Ablauf, Gruppen.
- **Entsperren, Kennwort setzen** (eigenes oder Vorschlag aus drei Wörtern, einmal angezeigt, Wechsel bei der nächsten
  Anmeldung wählbar), **deaktivieren** und **aktivieren**. Geändert wird nur das eine Attribut, bei
  userAccountControl nur das Bit 0x2, mit Vergleich des alten Werts.
- **Pflege:** Angaben bearbeiten (Funktion, Abteilung, Telefon, Mobil, Adresse, Büro, Beschreibung), Ablaufdatum setzen,
  Gruppen zuweisen und entfernen, **Austritt** in einem Schritt (Ablaufdatum, Vermerk, Gruppen weg, am Tag selbst
  deaktivieren; gelöscht wird nichts), **Verlauf** je Konto (auch für Verwalter und Leser), Export als CSV.
- **Vorlagen je OU:** Gruppen, Funktion, Abteilung, UPN-Suffix, Beschreibung, Kennwortwechsel und „sofort aktiv“
  werden beim Anlegen vorbelegt (Vorlage der OU oder der nächsten darüber), gebunden an die objectGUID.
- **Neues Konto** in einer OU mit Freigabe „Ändern“: Vor- und Nachname, Anmeldename (Vorschlag ohne Umlaute), UPN,
  Adresse, Funktion, Abteilung, Telefon, Gruppen aus den freigegebenen OUs, Kennwort, sofort aktiv oder nicht; auch
  „wie dieses Konto“ (OU, Funktion, Abteilung, Gruppen übernommen).
- **Anträge der Vorgesetzten:** Eintritt, Austritt, Änderung melden (eigene Rolle „Antragsteller“, sieht nur die
  eigenen Anträge); Verwalter legen das Konto aus dem Antrag heraus an, erledigen oder lehnen mit Begründung ab.
- **Organisation:** Baum der OUs mit ihren Freigaben.
- **Heute:** gesperrte Konten zum Entsperren, Zahl der deaktivierten, Konten mit Ablauf in 30 Tagen, Kennwörter mit
  Ablauf in 14 Tagen, Stand der Rechteprüfung.
- **Freigaben** je OU (Lesen oder Ändern), gebunden an die objectGUID: Umbenennen oder Verschieben der OU ändert die
  Freigabe nicht, eine neue OU gleichen Namens bekommt sie nicht.
- **Geschützte Konten** fasst OpenExclusa nie an: adminCount=1, Administrator, krbtgt, Mitglieder privilegierter
  Gruppen (auch verschachtelt, über tokenGroups), das Dienstkonto selbst.
- **Rechteprüfung des Dienstkontos:** was es braucht, hat und zu viel hat, wie das AD es selbst ausrechnet
  (allowedChildClassesEffective, allowedAttributesEffective, tokenGroups). Ist das Konto privilegiert oder darf es
  die Domänen-Admins ändern, sperrt OpenExclusa jede Änderung.
- **Skript zum Delegieren** der Rechte: [`tools/ad/rechte-delegieren.ps1`](tools/ad/rechte-delegieren.ps1)
  (PowerShell, über die GUIDs des Schemas, mit `-WhatIf`, `-Pruefen`, `-Entfernen`).
- **Rollen** je Mandant: Admin (Einstellungen, Freigaben), Verwalter (First Level: ändern), Leser (nur lesen),
  Antragsteller (nur Anträge).
  Anmeldung mit Passwort und zweitem Faktor, über das Verzeichnis (LDAPS, Gruppe → Rolle) oder Firmen-Login (OIDC).
- **Audit-Log** mit Hash-Kette: jede Änderung im AD mit Person, Konto, Grund, auch fehlgeschlagene Versuche.
- **Auslieferung:** Container-Abbild (OCI, ohne Betriebssystem, Nicht-root, schreibgeschützt), Docker Compose mit
  PostgreSQL, Debian-Paket, reproduzierbarer Bau, Stückliste (CycloneDX).

## Noch nicht in 0.1.0

Benachrichtigung per Mail (Exchange über SMTP), anpassbares Erscheinungsbild (Datenmodell beschlossen), Verschieben zwischen OUs, Klick-Demo, Handbuch auf
Englisch. Die Rechteprüfung kann das erweiterte Recht „Kennwort zurücksetzen“ nicht ablesen; es zeigt sich beim
ersten Zurücksetzen.

## Geprüft

- Go: Einheiten- und Datenbanktests (`go test ./...` mit `OPENEXCLUSA_TEST_DSN`).
- Gegen ein echtes AD (Samba 4 als Domänencontroller, LDAPS) mit `OPENEXCLUSA_TEST_AD`: Suche, Schutz, Entsperren,
  Deaktivieren, Aktivieren, Kennwort (auch zu kurz), Anlegen mit Gruppe, Rechteprüfung, über die API mit allen Rollen
  und dem Audit-Log. **Gegen ein Windows-AD ungeprüft.**
- Oberfläche im Browser hell und dunkel, 1360 und 390 px, ohne Querscrollen.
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
| `internal/server` | API, Anmeldung, Rollen, Freigaben (`ad.go`) |
| `internal/db/migrations` | Schema mit Row-Level Security |
| `web/src` | Oberfläche (React, TypeScript); Kontenverwaltung in `Verzeichnis.tsx` |
| `deploy/docker` | Docker Compose mit PostgreSQL |
| `tools/ad` | PowerShell-Skript zum Delegieren der Rechte |
| `tools/build` | reproduzierbarer Bau: Programme, Debian-Pakete, OCI-Abbild, Prüfsummen |
