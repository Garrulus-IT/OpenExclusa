# Etappe „Helpdesk“ (0.13.0): Stand

Diese Datei führt den Stand der Etappe je Punkt. Sie verschwindet mit der Freigabe von 0.13.0; was dann gilt, steht im Handbuch.

Zustände: **fertig** (gebaut, geprüft, im Zweig), **Server fertig** (Datenbank, Server und Tests stehen, die Oberfläche fehlt), **offen**, **zurückgestellt** (mit Grund).

## A Rollen und Gruppen

| Punkt | Inhalt | Stand |
|---|---|---|
| A1 | Eigene Rollen | fertig |
| A2 | Gruppen im AD anlegen | fertig (am Windows-AD ungeprüft) |
| A3 | Gruppe berechtigen | fertig |
| A4 | „Wer hat Zugriff auf …?“ | fertig (Seite „Gruppen“, Mitglieder samt verschachtelter Gruppen mit Weg; außerhalb der Freigaben nur gezählt) |
| A5 | „Warum hat die Person das?“ | fertig (am Konto „Alle Gruppen mit Weg“) |
| A6 | Befristete Mitgliedschaft | fertig (Feld „bis“ beim Hinzufügen; Vorgang „gruppe_weg“ am Tag danach; Migration 0022) |
| A7 | Gruppen mit Besitzer | fertig (Besitzer je Gruppe, Aufnahmen als Anfrage, Zustimmung führt im Namen der anfragenden Person aus; Migration 0023) |
| A8 | Rezertifizierung durch die Leitung | fertig (Runden mit Frist; Leitungen entscheiden je Mitgliedschaft; Verwalter und Admins führen Entfernungen aus; Migration 0024) |
| A9 | Berechtigungsantrag für Bestandskonten | fertig (Katalogeinträge für vorhandene Konten; Besitzer stimmen zuerst zu, dann entscheidet und führt die IT aus; Migration 0025) |
| A10 | Verteilerlisten pflegen | fertig (Mitglieder aufnehmen und entfernen im Gruppendetail über den Weg am Konto; Mail-Adresse bei Verteilern; ohne Migration) |
| A11 | Leere und verwaiste Gruppen | fertig (Kennzeichen und Filter „leer“, „ungenutzt“ auf der Seite „Gruppen“; Löschen bleibt im AD) |

### Festlegungen zu A1 bis A3

- Eine eigene Rolle ist die feste Rolle „Leser“ plus eine Auswahl aus sieben Aktionen: entsperren, Kennwort setzen, deaktivieren, aktivieren, Angaben pflegen, Ablaufdatum, Gruppen ändern. Anlegen, Wechsel und Austritt bleiben bei Verwaltern und Admins: Diese Abläufe greifen in Vorgänge, Aufträge und Freigaben und lassen sich nicht auf eine einzelne Aktion begrenzen.
- Optional ein Bereich: eine Teilmenge der OUs mit Freigabe „Ändern“. Ohne Bereich gilt die Rolle in allen.
- Der Schutz aus 0.11.0 (geschützte Konten, Rollengruppen, Schutzliste), Vier-Augen und die Drosselung gelten für eigene Rollen unverändert. Bestätigen kann eine Vier-Augen-Anfrage weiterhin nur, wer Verwalter oder Admin ist.
- Zuweisen: von Hand durch Admins (nicht sich selbst, nicht an Admins oder Verwalter) oder über eine Gruppe des Verzeichnisses.
- Gruppen anlegen: nur Admins, Name mit einstellbarem Präfix (ab Werk `OE-`), nur in OUs mit Freigabe „Ändern“, Sicherheitsgruppe oder Verteiler. Das Dienstkonto braucht das Recht, in der OU Gruppen anzulegen (`tools/ad/rechte-delegieren.ps1`, Modus `GruppenAnlegen`; am Windows-AD ungeprüft).
- Gruppe berechtigen: Die Gruppe wird einer festen oder eigenen Rolle zugeordnet. Ab dann ändert OpenExclusa ihre Mitglieder nicht mehr; wer hinein soll, wird im AD aufgenommen.

### Festlegungen zu A6

- Eine Befristung ist ein geplanter Vorgang der Art `gruppe_weg` (wie Austritt und Wechsel): planen nur Verwalter
  und Admins, keine eigenen Rollen; ausgeführt im Namen der planenden Person, solange sie Verwalter oder Admin ist;
  `Membership` fragt den Schutz unmittelbar vor dem Schreiben.
- „bis“ ist der letzte Tag der Mitgliedschaft (heute bis in drei Jahren); entfernt wird am Tag danach.
- Entfernen von Hand bricht eine geplante Befristung derselben Gruppe ab. Höchstens 5000 offene Befristungen je
  Mandant.
- Abweichung: Block A hat damit zwei Migrationen (0021, 0022), weil 0021 auf Philipps Wort schon auf `main` liegt
  und nicht mehr geändert wird.

### Festlegungen zu A7

- Besitzer sind Personen in OpenExclusa mit beliebiger Rolle im Mandanten, eingetragen von Admins, höchstens 10 je
  Gruppe; nur für Gruppen, die OpenExclusa vergibt (nicht privilegiert, ohne Rolle, nicht auf der Schutzliste), in
  OUs mit Freigabe „Ändern“.
- Nur das Aufnehmen über das Konto (Gruppe hinzufügen) wird zur Anfrage. Gruppen aus Vorlagen beim Anlegen und beim
  Wechsel kommen ohne Anfrage (die Vorlage legt ein Admin fest); Anträge mit Katalog folgen in A9.
- Die Zustimmung ersetzt Vier-Augen; ausgeführt wird im Namen der anfragenden Person mit ihrem Bereich und ihren
  Rechten, eine Befristung plant sie mit. Anfragen verfallen nach 14 Tagen. Eine Benachrichtigung per Mail an Besitzer
  fehlt noch (gehört zu B15).
- Abweichung: dritte Migration in Block A (0023), aus demselben Grund wie 0022.

### Festlegungen zu A8

- Eine Runde erfasst die direkten Mitgliedschaften in vergebbaren Gruppen (in OUs mit Freigabe „Ändern“, nicht
  privilegiert, ohne Rolle); geschützte Konten bleiben außen vor. Höchstens 10000 Konten und 20000 Mitgliedschaften je
  Runde, 20 offene Runden je Mandant. Verschachtelte Mitgliedschaften entscheidet die Leitung nicht (sie ändern sich
  an der Gruppe, nicht am Konto).
- Zuständig ist die Leitung wie bei Anträgen (nächste OU nach oben mit Leitung, Stichtag Start der Runde). Mehrere
  Leitungen einer Einheit entscheiden je für sich; sind sie uneinig, bleibt die Mitgliedschaft.
- Entscheiden entfernt nichts. Entfernen führen Verwalter und Admins aus, ohne Vier-Augen und ohne Drosselung (die
  Leitung hat entschieden, die IT bestätigt mit dem Ausführen); der Schutz wird je Mitgliedschaft unmittelbar vor dem
  Schreiben geprüft. Eigene Rollen führen nicht aus. Eine Befristung derselben Gruppe wird dabei abgebrochen.
- Unbeantwortetes bleibt bestehen; es gibt keine automatische Entfernung nach der Frist.
- Abweichung: vierte Migration in Block A (0024), aus demselben Grund wie 0022.

### Festlegungen zu A9

- Beantragen: Leitungen nur für Konten unter Einheiten, die sie heute leiten, und nur mit Katalogeinträgen dieser
  Einheiten (wie beim Eintritt); Verwalter und Admins für alle Konten ihrer Freigaben und alle aktiven Einträge.
  Höchstens zehn Einträge je Antrag, 200 Anträge je Person und Tag, 2000 laufende je Mandant.
- Hat die Gruppe Besitzer (A7), stimmt zuerst einer zu; das allein ändert nichts im AD. Ausgeführt wird immer erst
  durch Verwalter oder Admins, mit ihren Rechten (H1: niemand bekommt mehr, als ein Verwalter darf). Die IT-Zustimmung
  ersetzt Vier-Augen, weil der Antrag die erste Person ist; über den eigenen Antrag entscheidet nie dieselbe Person.
- Anträge verfallen nicht; die beantragende Person kann sie zurückziehen, solange nichts entschieden ist.
- Keine Mail bei neuen Anträgen (gehört zu B15).
- Abweichung: fünfte Migration in Block A (0025), aus demselben Grund wie 0022.

### Festlegungen zu A10

- Gepflegt wird an jeder Gruppe, die OpenExclusa vergibt (Verteiler wie Sicherheitsgruppen): Konten aufnehmen und
  unmittelbare Konten entfernen. Geschrieben wird über `POST …/konten/{id}/gruppen`, also mit Besitzer-Anfrage (A7),
  Vier-Augen, Drosselung, Befristungsabbruch und Schutz wie am Konto. Der Server sagt, ob gepflegt werden darf
  (`darf_pflegen`, je Mitglied `entfernbar`).
- Nicht in dieser Etappe: Kontakte und verschachtelte Gruppen als Mitglieder, Mail-Adresse oder Name des Verteilers
  ändern (das braucht Exchange-Attribute; nach H6 bleibt es beim AD bzw. Exchange).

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
