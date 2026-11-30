# Handbuch (0.1.0)

## Rollen

| Rolle | darf |
| --- | --- |
| Antragsteller (Vorgesetzte) | nur Anträge stellen und den eigenen Stand sehen, kein Zugriff aufs Verzeichnis |
| Leser | Konten und OUs ansehen |
| Verwalter (First Level) | dazu entsperren, Kennwort setzen, deaktivieren, aktivieren, Konten anlegen, nur in OUs mit Freigabe „Ändern“; Anträge bearbeiten |
| Admin | dazu Anbindung, Freigaben, Rechteprüfung, Konten und Rollen von OpenExclusa, Audit-Log |

Rollen gelten für einen Mandanten und alles darunter. Vergeben unter Verwaltung › Konten oder über eine Gruppe im
Verzeichnis (Verwaltung › Verzeichnis, Gruppe → Rolle).

## Einrichten (Admin)

1. **Dienstkonto** im AD anlegen und Rechte delegieren: `tools/ad/rechte-delegieren.ps1` (siehe betrieb.md).
2. **Verwaltung › Verzeichnis:** LDAPS-Anbindung mit dem Dienstkonto anlegen und testen.
3. **Verwaltung › Active Directory:** die Anbindung für die Kontenverwaltung wählen, OUs freigeben. Zum Ausprobieren
   zuerst nur eine Test-OU mit „Ändern“, die übrigen OUs mit „Lesen“ oder gar nicht.
4. **Vorlagen je OU** (gleiche Seite): Gruppen und Vorgaben, die beim Anlegen in dieser OU und darunter vorbelegt
   werden.
5. **Rechteprüfung** ansehen: Alles „passt“, nichts „zu viel“. „Ungeprüft“ beim Kennwort ist normal.

## Alltag

- **Heute:** gesperrte Konten mit einem Klick öffnen und entsperren.
- **Konten:** suchen (auch über das Suchfeld oben, Strg+K), Konto anklicken, rechts Angaben und Aktionen. Ein Grund
  (Ticket, Anruf) landet im Audit-Log.
- **Kennwort setzen:** Feld leer lassen, dann schlägt OpenExclusa ein Kennwort aus drei Wörtern vor. Es erscheint
  genau einmal; kopieren und der Person sicher mitteilen. „Bei der nächsten Anmeldung ändern lassen“ ist voreingestellt.
- **Deaktivieren** fragt nach. Aktivieren geht ohne Nachfrage.
- **Neues Konto:** OU wählen, Namen eintragen (Anmeldename wird vorgeschlagen), Gruppen ankreuzen, anlegen. Ohne
  Kennwort gibt es einen Vorschlag, einmal angezeigt. Schlägt ein Schritt nach dem Anlegen fehl (Kennwortrichtlinie,
  Gruppe), bleibt das Konto deaktiviert stehen und die Meldung sagt, woran es lag.
- **Pflegen:** im Konto „Angaben bearbeiten“, „Ablaufdatum setzen“ (letzter gültiger Tag), Gruppen hinzufügen oder
  mit × entfernen (nur Gruppen aus freigegebenen OUs, nie privilegierte).
- **Austritt:** letzter Arbeitstag (leer: heute), auf Wunsch Gruppen entfernen. OpenExclusa setzt das Ablaufdatum,
  schreibt „Austritt TT.MM.JJJJ“ vor die Beschreibung und deaktiviert das Konto, wenn der Tag nicht in der Zukunft
  liegt. Gelöscht wird nichts.
- **Neues Konto wie dieses:** übernimmt OU, Funktion, Abteilung und Gruppen; Namen und Kennwort sind neu.
- **Verlauf** im Konto zeigt, was über OpenExclusa geändert wurde, von wem und warum (Änderungen direkt im AD nicht).
- **Export:** in der Kontenliste „Als CSV exportieren“ (Semikolon, für Excel); der Export steht im Audit-Log.
- **Anträge:** Vorgesetzte (Rolle Antragsteller) melden Eintritt, Austritt oder Änderung; sie sehen nur ihre
  eigenen Anträge und deren Stand und können offene zurückziehen. Verwalter sehen unter „Anträge“ (und als Kachel
  auf „Heute“) die offenen. Bei einem Eintritt führt „Konto anlegen“ zu „Neues Konto“, vorbelegt aus dem Antrag;
  nach dem Anlegen ist der Antrag erledigt, ein „befristet bis“ wird als Ablaufdatum gesetzt. Austritt und Änderung
  erledigt man am Konto und markiert den Antrag dann als erledigt. Ablehnen nur mit Begründung.
- **Geschützte Konten** (Raute) zeigt OpenExclusa an, ändert sie aber nie. Das geht nur im AD selbst.

## Was im Audit-Log steht

`ad.konto.entsperrt`, `ad.konto.kennwort_gesetzt`, `ad.konto.deaktiviert`, `ad.konto.aktiviert`, `ad.konto.angelegt`,
`ad.konto.geaendert` (alte und neue Werte), `ad.konto.ablauf_gesetzt`, `ad.konto.gruppe_hinzu|gruppe_weg`,
`ad.konto.austritt`, `ad.konten.export`, `antrag.gestellt|erledigt|abgelehnt|zurueckgezogen`, `ad.konto.fehlgeschlagen.<aktion>` (mit Fehler), `ad.freigabe.angelegt|geaendert|entfernt`, `ad.anbindung.gesetzt`;
jeweils mit Person, Konto (DN, Anmeldename, objectGUID) und Grund. Kennwörter stehen nie darin.
