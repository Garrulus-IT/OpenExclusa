# Etappe „Helpdesk“ (0.13.0): Stand

Diese Datei führt den Stand der Etappe je Punkt. Sie verschwindet mit der Freigabe von 0.13.0; was dann gilt, steht im Handbuch.

Zustände: **fertig** (gebaut, geprüft, im Zweig), **Server fertig** (Datenbank, Server und Tests stehen, die Oberfläche fehlt), **offen**, **zurückgestellt** (mit Grund).

## A Rollen und Gruppen

| Punkt | Inhalt | Stand |
|---|---|---|
| A1 | Eigene Rollen | fertig |
| A2 | Gruppen im AD anlegen | fertig (am Windows-AD ungeprüft) |
| A3 | Gruppe berechtigen | fertig |
| A4 | „Wer hat Zugriff auf …?“ | offen; Lesefunktion `GroupMembers` in `internal/ad/zugriff.go` steht, Server und Oberfläche fehlen |
| A5 | „Warum hat die Person das?“ | offen; Lesefunktion `MembershipPaths` steht, Server und Oberfläche fehlen |
| A6 | Befristete Mitgliedschaft | offen |
| A7 | Gruppen mit Besitzer | offen |
| A8 | Rezertifizierung durch die Leitung | offen |
| A9 | Berechtigungsantrag für Bestandskonten | offen |
| A10 | Verteilerlisten pflegen | offen |
| A11 | Leere und verwaiste Gruppen | offen; Lesefunktion `GroupOverview` (Art, Zahl der Mitglieder) steht |

### Festlegungen zu A1 bis A3

- Eine eigene Rolle ist die feste Rolle „Leser“ plus eine Auswahl aus sieben Aktionen: entsperren, Kennwort setzen, deaktivieren, aktivieren, Angaben pflegen, Ablaufdatum, Gruppen ändern. Anlegen, Wechsel und Austritt bleiben bei Verwaltern und Admins: Diese Abläufe greifen in Vorgänge, Aufträge und Freigaben und lassen sich nicht auf eine einzelne Aktion begrenzen.
- Optional ein Bereich: eine Teilmenge der OUs mit Freigabe „Ändern“. Ohne Bereich gilt die Rolle in allen.
- Der Schutz aus 0.11.0 (geschützte Konten, Rollengruppen, Schutzliste), Vier-Augen und die Drosselung gelten für eigene Rollen unverändert. Bestätigen kann eine Vier-Augen-Anfrage weiterhin nur, wer Verwalter oder Admin ist.
- Zuweisen: von Hand durch Admins (nicht sich selbst, nicht an Admins oder Verwalter) oder über eine Gruppe des Verzeichnisses.
- Gruppen anlegen: nur Admins, Name mit einstellbarem Präfix (ab Werk `OE-`), nur in OUs mit Freigabe „Ändern“, Sicherheitsgruppe oder Verteiler. Das Dienstkonto braucht das Recht, in der OU Gruppen anzulegen (`tools/ad/rechte-delegieren.ps1`, Modus `GruppenAnlegen`; am Windows-AD ungeprüft).
- Gruppe berechtigen: Die Gruppe wird einer festen oder eigenen Rolle zugeordnet. Ab dann ändert OpenExclusa ihre Mitglieder nicht mehr; wer hinein soll, wird im AD aufgenommen.

### Vorschlag für A4 bis A11 (noch nicht gebaut)

- Eine neue Seite „Gruppen“ in der Leiste: Gruppen der freigegebenen OUs mit Art, Zahl der Mitglieder, Kennzeichen
  „mit Rolle“, „leer“, „ungenutzt“ (leer und in keiner Vorlage, keinem Katalog, keinem Funktionspostfach). Von dort
  A4 (Mitglieder samt Weg), A7 (Besitzer), A10 (Verteiler), A11.
- Mitglieder außerhalb der freigegebenen OUs werden nur gezählt, nicht genannt (Mandantentrennung).
- A5 in der Kontoansicht: alle wirksamen Gruppen mit dem Weg („über Projekt Nord Leitung › Projekt Nord“).
- A6: Tabelle für befristete Mitgliedschaften, entfernt vom vorhandenen Hintergrundlauf der Vorgänge über
  `ad.Permit`, im Namen der Person, die befristet hat.
- A7 bis A9 hängen zusammen: Ein Berechtigungsantrag für ein Bestandskonto geht an den Besitzer der Gruppe, sonst an
  die IT; die Rezertifizierung legt der Leitung die Mitgliedschaften ihrer Einheit zur Entscheidung vor.

## B Anruf am Helpdesk

B1 bis B15: offen.

## C Konten

C1 bis C14: offen.

## D Rechner und Geräte

D1 bis D6: offen.

## E Postfach, Telefon, Lizenzen

E1 bis E9: offen.

## F Ablauf

F1 bis F8: offen.

## G Auswertung und Schnittstellen

G1 bis G9: offen.
