# Handbuch (0.12.0)

OpenExclusa ist die Benutzerverwaltung im Active Directory für den First Level: Konten suchen, entsperren, Kennwort
setzen, anlegen, wechseln lassen und austreten lassen, nur in freigegebenen Organisationseinheiten (OUs) und mit einem
Dienstkonto, das nur darf, was es braucht. Dieses Handbuch beschreibt die Oberfläche. Installation und Betrieb stehen
in `installation.md` und `betrieb.md`.

## Rollen

| Rolle | darf |
| --- | --- |
| Antragsteller (Vorgesetzte) | Anträge stellen (Eintritt, Austritt, Änderung) und den eigenen Stand sehen; als Leitung einer Einheit Berechtigungen zu Eintrittsmeldungen beantragen; kein Zugriff aufs Verzeichnis |
| HR | Eintrittsmeldungen erfassen (einzeln oder aus einer Datei), berichtigen (bis die Leitung eingereicht hat) und stornieren, den Stand sehen; keine Anträge, Positionen oder Verzeichnisdaten |
| Leser | Konten, OUs, Vorgänge und Aufträge ansehen |
| Verwalter (First Level) | dazu entsperren, Kennwort setzen, deaktivieren, aktivieren, Konten anlegen, pflegen, wechseln lassen, Austritte, nur in OUs mit Freigabe „Ändern“; Anträge bearbeiten, Aufträge abhaken, Anfragen anderer bestätigen (Vier-Augen) |
| Admin | dazu Anbindung, Freigaben, Vorlagen, Leitungen, Namensregel, Vier-Augen und Drosselung, Dienstleister, Funktionspostfächer, Mail des Mandanten, Erscheinungsbild, Konten und Rollen von OpenExclusa, Audit-Log |
| Betreiber | eine Person der Installation: Mail-Server, Netzfreigabe, Vorgabe des Erscheinungsbilds, Anker der Audit-Kette |

Rollen gelten für einen Mandanten und alles darunter. Vergeben unter Verwaltung › Konten oder über eine Gruppe im
Verzeichnis (Verwaltung › Verzeichnis, Gruppe → Rolle). Admins und Verwalter melden sich mit zweitem Faktor an.

### Eigene Rollen

Zwischen Leser und Verwalter liegt oft zu viel: Der Empfang soll entsperren können, aber keine Konten anlegen. Dafür
legt ein Admin unter Verwaltung › Active Directory › Eigene Rollen eine Rolle mit Namen an und kreuzt an, was sie
darf: entsperren, Kennwort setzen, deaktivieren, aktivieren, Angaben pflegen, Ablaufdatum setzen, Gruppen ändern.
Auf Wunsch gilt sie nur in einem Teil der Organisationseinheiten mit Freigabe „Ändern“.

- Eine eigene Rolle ist immer „Leser plus Auswahl“. Sie kann nie mehr als ein Verwalter. Konten anlegen, Wechsel und
  Austritt bleiben bei Verwaltern und Admins.
- Der Schutz gilt unverändert: geschützte Konten, privilegierte Gruppen und Gruppen mit Rolle fasst auch eine eigene
  Rolle nicht an. Vier-Augen und Drosselung gelten ebenso; bestätigen können eine Anfrage nur Verwalter und Admins.
- Zuweisen: von Hand an eine Person mit der Rolle Leser (nicht an sich selbst, nicht an Verwalter oder Admins) oder
  über eine Gruppe im Verzeichnis (siehe „Gruppen mit Rolle“).
- Wer eine eigene Rolle hat, sieht am Konto nur die Knöpfe, die sie erlaubt. Der Server prüft dasselbe noch einmal.

## Installieren

`apt install ./openexclusa_<version>_amd64.deb` richtet alles selbst ein und gibt einen Link aus. Im Browser öffnen:
Hauptmandant, erster Admin (zugleich Betreiber), Adresse und Zertifikat (eigene Wurzel oder eigenes Zertifikat).
Danach lässt sich alles in der Oberfläche einstellen; Einzelheiten in `installation.md`.

**Mit Docker:** Ordner mit `compose.yaml` anlegen, `docker compose up -d`, den Einmal-Link aus
`docker compose logs openexclusa` öffnen; weiter wie oben. OpenExclusa bringt seine eigene PostgreSQL mit, Passwörter
und Schlüssel erzeugt es selbst. Einzelheiten und Betrieb ohne Internet in `deploy/docker/LIESMICH.md`.

## Einrichten (Admin)

1. **Dienstkonto** im AD anlegen und Rechte delegieren: `tools/ad/rechte-delegieren.ps1` (siehe `betrieb.md`). Für
   den Wechsel zwischen OUs zusätzlich mit dem Modus „Verschieben“.
2. **Verwaltung › Verzeichnis:** LDAPS-Anbindung mit dem Dienstkonto anlegen und testen.
3. **Verwaltung › Active Directory:** die Anbindung für die Kontenverwaltung wählen und OUs freigeben: „Lesen“ oder
   „Ändern“. Gruppen lassen sich nur zuweisen, wenn ihre OU mit „Ändern“ freigegeben ist. Zum Ausprobieren zuerst nur
   eine Test-OU mit „Ändern“. Vor dem Freigeben zum Ändern nennt OpenExclusa, wie viele geschützte Konten und nicht
   vergebbare Gruppen in der OU liegen. Die Domänenwurzel und die OU der Domänencontroller gibt es nicht frei;
   `CN=Users` und `CN=Builtin` zum Ändern nur nach einer Warnung, die zu bestätigen ist (mit Audit-Eintrag).
   Besser ist eine eigene OU für die Konten, die der First Level pflegen soll.
4. **Schutz** (Verwaltung › Active Directory): die Schutzliste pflegen, siehe „Was der Schutz erkennt und was
   nicht“. Darunter **Anmeldenamen und Mail-Adressen:** die Mail-Domänen der Anbindung; nur aus ihnen schreibt
   OpenExclusa Adressen an Konten. Vorgabe sind die Anmeldedomänen der Anbindung.
5. **Vorlagen je OU:** Gruppen, Funktion, Abteilung, UPN-Suffix (nur Endungen, die das Verzeichnis für die Domäne
   oder die OU kennt), Beschreibung, Kennwortwechsel und „sofort aktiv“.
   Eine Vorlage gilt für die OU und alles darunter; tiefere Vorlagen erben die Gruppen der höheren und können
   einzelne davon ausnehmen („Geerbte Gruppen nicht übernehmen“). Mit „Gültig ab“ lässt sich eine Änderung zu einem
   Stichtag vorbereiten; bis dahin gilt die bisherige Fassung.
6. **Leitungen** (Organisation › OU): Wer leitet die Einheit, ab wann? Leitungen sehen ihre Einheiten beim Antrag
   und werden bei „Konten ohne Antrag“ als zuständig genannt.
7. **Anmeldenamen:** Muster wie `{vorname}.{nachname}` oder `{v}{nachname}{nr}` mit Nummernkreis. Umlaute werden
   umschrieben, belegte Namen übersprungen.
8. **Vier Augen und Drosselung:** welche Aktionen eine zweite Person bestätigen muss, und wie viele Änderungen eine
   Person je Minute und Stunde machen darf. Ein Untermandant kann die Vorgabe von oben nur verschärfen.
9. **Dienstleister:** Wer bekommt bei Eintritt, Austritt oder Wechsel automatisch einen Auftrag per Mail (etwa
   „Nebenstelle einrichten“)?
10. **Funktionspostfächer:** Name, Adresse und die AD-Gruppe, die den Zugriff steuert. OpenExclusa gibt Zugriff über
   die Gruppe; das Postfach selbst legt der Dienstleister an (ohne Exchange-Zugriff).
11. **Rechteprüfung** ansehen: alles „passt“, nichts „zu viel“. „Ungeprüft“ beim Kennwort ist normal (das AD verrät
    dieses Recht nicht), ebenso bei OUs ohne Konten.
12. **Anbindungen** (Verwaltung › Active Directory, nur Admins): DMS und Ticketsystem (OpenPforte)
    eintragen und mit „Verbindung prüfen“ testen. Siehe „Protokolle, DMS und Ticketsystem“.
    Ohne Abtippen geht es für OpenPforte, OpenInventar und OpenChronik unter Verwaltung › Verbund, siehe „Verbund“.
13. **Gruppen anlegen** (nur Admins): eine neue, leere Sicherheitsgruppe oder einen Verteiler in einer OU mit Freigabe
    „Ändern“ anlegen. Der Name beginnt mit einem einstellbaren Präfix (ab Werk `OE-`). Das Dienstkonto braucht dafür
    das Recht, in dieser OU Gruppen anzulegen: `tools/ad/rechte-delegieren.ps1 -Modus GruppenAnlegen`; die
    Rechteprüfung zeigt, ob es da ist. Löschen kann OpenExclusa Gruppen nicht.
14. **Gruppen mit Rolle** (nur Admins): eine Gruppe aus dem Verzeichnis einer festen oder eigenen Rolle zuordnen. Wer
    Mitglied ist, bekommt die Rolle bei der nächsten Anmeldung. **Ab der Zuordnung ändert OpenExclusa die Mitglieder
    dieser Gruppe nicht mehr**, und ihre Mitglieder sind geschützte Konten: Wer die Rolle bekommen soll, wird im AD
    selbst aufgenommen. Sonst könnte sich jemand mit dem Recht „Gruppen ändern“ selbst Rechte geben.

## Alltag

- **Heute:** was ansteht: Anfragen, die auf eine zweite Person warten, geplante Vorgänge, offene Anträge und
  Aufträge, gesperrte Konten, Konten mit Ablauf in 30 Tagen, Kennwörter mit Ablauf in 14 Tagen, Konten ohne Antrag.
- **Konten:** suchen (auch über das Suchfeld oben, Strg+K), Konto anklicken, rechts Angaben und Aktionen. Ein Grund
  (Ticket, Anruf) landet im Audit-Log.
- **Kennwort setzen:** Feld leer lassen, dann schlägt OpenExclusa ein Kennwort aus drei Wörtern vor. Es erscheint
  genau einmal; kopieren und der Person sicher mitteilen. Setzen Verwalter ein Kennwort oder legen ein Konto an, muss
  es bei der nächsten Anmeldung geändert werden; nur Admins können darauf verzichten.
- **Deaktivieren** fragt nach. Aktivieren geht ohne Nachfrage.
- **Neues Konto:** OU wählen, Namen eintragen. Anmeldename nach der Namensregel, Gruppen und Vorgaben aus der
  wirksamen Vorlage. Wo der Antrag von der Vorlage abweicht, zeigt der Abgleich nur die Abweichungen: `=` wie
  Vorlage, `+` zusätzlich, `!` nicht vergeben. „Gruppen wie Kollege“ übernimmt die Gruppen eines anderen Kontos (nur
  aus Freigaben, nie privilegierte). Ohne Kennwort gibt es einen Vorschlag, einmal angezeigt. Auf Wunsch geht der
  Anmeldename per Mail an die Person oder die Vorgesetzten, nie das Kennwort.
- **Pflegen:** im Konto „Angaben bearbeiten“, „Ablaufdatum setzen“ (letzter gültiger Tag), Gruppen hinzufügen oder
  entfernen.
- **Befristete Mitgliedschaft** (Verwalter und Admins): beim Hinzufügen einer Gruppe unter „bis“ den letzten Tag
  eintragen. Am Tag danach nimmt der Hintergrundlauf die Gruppe wieder weg, im Namen der Person, die befristet hat,
  und nur, wenn sie dann noch Verwalter oder Admin ist und der Schutz es zulässt (sonst steht der Vorgang auf
  „Fehler“ mit Grund, und die Gruppe bleibt). Die Befristung steht unter „Vorgänge“ am Konto und auf „Heute“ und
  lässt sich dort abbrechen; wer die Gruppe vorher von Hand entfernt, bricht sie damit ebenfalls ab. Mit Vier-Augen
  gilt das Datum erst, wenn die zweite Person bestätigt.
- **Gruppen mit Besitzer:** Ein Admin trägt unter „Gruppen“ in der Gruppe Besitzer ein, auch Leitungen ohne Zugriff
  aufs Verzeichnis (höchstens 10). Wer nicht selbst Besitzer ist und ein Konto in diese Gruppe aufnimmt, stellt damit
  eine Anfrage; im AD ändert sich noch nichts. Besitzer sehen sie auf „Heute“ oder unter „Anträge“ und stimmen zu oder
  lehnen ab (mit Notiz). Bei Zustimmung nimmt OpenExclusa das Konto im Namen der anfragenden Person auf, mit ihren
  Rechten und nur, wenn der Schutz es zulässt; die Zustimmung ersetzt dabei Vier-Augen. Über die eigene Anfrage
  entscheidet nie dieselbe Person. Anfragen verfallen nach 14 Tagen und lassen sich zurückziehen. Entfernen braucht
  keine Zustimmung. Gruppen aus Vorlagen beim Anlegen und beim Wechsel kommen ohne Anfrage, weil ein Admin die
  Vorlage festgelegt hat.
- **Rezertifizierung:** Ein Admin startet unter Verwaltung › Active Directory eine Runde mit Bezeichnung und Frist
  (höchstens ein Jahr), wahlweise nur für einen Teil der OUs mit Freigabe „Ändern“. OpenExclusa hält fest, welche
  vergebbaren Gruppen jedes Konto direkt hat (ohne geschützte Konten und privilegierte Gruppen), und legt sie der
  zuständigen Leitung vor (wie bei Anträgen: die nächste OU nach oben mit Leitung). Konten ohne zuständige Leitung
  werden nur gezählt. Leitungen sehen ihre Liste auf „Heute“ oder unter „Anträge“ und wählen je Mitgliedschaft
  „Behalten“ oder „Entfernen“, auch „Alle offenen behalten“; ist das Mailen an Leitungen eingeschaltet, kommt eine
  Mail. Im AD ändert sich dabei nichts. Verwalter und Admins sehen den Stand je Leitung (auf „Heute“, solange die
  Runde läuft) und führen die Entfernungen aus, mit ihren Rechten und den Prüfungen des Schutzes, je Aufruf höchstens
  500. Sind sich zwei Leitungen derselben Einheit uneinig, bleibt die Mitgliedschaft. Was niemand beantwortet, bleibt,
  wie es ist. Abschließen kann nur ein Admin; danach entscheidet niemand mehr. Jede Entscheidung und jede Entfernung
  steht im Protokoll.
- **Berechtigungen für bestehende Konten:** Unter „Anträge“ beantragt eine Leitung für ein Konto ihrer Einheiten einen
  oder mehrere Einträge des Katalogs (Konto suchen, ankreuzen, optional ein Grund); Verwalter und Admins können das für
  alle Konten ihrer Freigaben. Wo das Konto schon Mitglied ist, entsteht kein Antrag; geschützte Konten gehen nicht.
  Hat die Gruppe einen Besitzer, stimmt zuerst einer von ihnen zu (auf „Heute“ oder unter „Anträge“). Danach liegt der
  Antrag bei der IT: Verwalter und Admins genehmigen ihn und nehmen das Konto damit sofort auf, mit ihren eigenen
  Rechten und den Prüfungen des Schutzes, oder lehnen ab. Über den eigenen Antrag entscheidet immer eine andere Person;
  zurückziehen lässt er sich, solange nichts entschieden ist. Jeder Schritt steht im Protokoll.
- **Gruppen** (eigener Punkt in der Leiste, für alle mit Zugriff aufs Verzeichnis): alle Gruppen der
  freigegebenen OUs mit Art, Zahl der Mitglieder und Kennzeichen „geschützt“, „Rolle in OpenExclusa“, „leer“ und
  „ungenutzt“ (leer, in keiner Vorlage, keinem Katalogeintrag und keinem Funktionspostfach, ohne Rolle und nicht
  geschützt; ob eine Datei- oder Anwendungsberechtigung an der Gruppe hängt, sieht OpenExclusa nicht). Ein Klick
  zeigt **„Wer hat Zugriff?“**: alle Mitglieder samt verschachtelter Gruppen, je mit dem Weg („über Projekt Nord“).
  Mitglieder und Gruppen außerhalb der freigegebenen OUs werden nur gezählt, nicht genannt. Bei Verteilern steht die
  Mail-Adresse dabei. **Mitglieder pflegen:** Wer Gruppen ändern darf, sucht in einer Gruppe einer OU mit Freigabe
  „Ändern“ ein Konto und nimmt es auf oder entfernt unmittelbare Mitglieder (nicht bei privilegierten Gruppen und
  Gruppen mit Rolle). Das geht denselben Weg wie am Konto: Hat die Gruppe Besitzer, wird die Aufnahme zur Anfrage;
  Vier-Augen, Drosselung und Schutz gelten unverändert. Verschachtelte Gruppen und Kontakte als Mitglieder pflegt das AD
  selbst.
- **Warum hat die Person das?** Am Konto „Alle Gruppen mit Weg“ aufklappen: jede Gruppe, in der das Konto wirksam ist,
  mit dem kürzesten Weg über verschachtelte Gruppen. Die primäre Gruppe (meist „Domänen-Benutzer“) fehlt, weil das
  Verzeichnis sie nicht als Mitgliedschaft führt.
- **Wechsel:** Konto in eine andere OU verschieben, sofort oder zu einem Tag. Mit „Gruppen abgleichen“ fallen die
  Gruppen der alten Vorlage weg und die der neuen kommen dazu; was außerhalb der Freigaben liegt, bleibt unberührt
  und steht im Ergebnis.
- **Austritt:** letzter Arbeitstag, auf Wunsch Gruppen entfernen. OpenExclusa setzt sofort das Ablaufdatum und den
  Vermerk „Austritt TT.MM.JJJJ“; liegt der Tag in der Zukunft, nimmt der Hintergrundlauf am Tag die Gruppen und
  deaktiviert das Konto. Gelöscht wird nichts.
- **Geplante Vorgänge** (Wechsel, Austritt) stehen auf „Heute“ und im Konto; abbrechen geht bis zum Tag. Ein
  abgebrochener Vorgang storniert die Aufträge, die dafür an Dienstleister gingen. Geplante Vorgänge laufen nur,
  solange die planende Person noch aktiv und Admin oder Verwalter ist und die Anbindung eingeschaltet ist.
- **Vier Augen:** Ist eine Aktion so eingestellt, wartet sie auf eine zweite Person. Diese sieht auf „Heute“ alle
  Angaben der Anfrage (OU und Gruppen mit Namen, bei Angaben alt → neu) und bestätigt oder lehnt ab. Ausgeführt
  wird im Namen der bestätigenden Person, mit allen Prüfungen. Ein Kennwort wird nicht gespeichert: Die zweite
  Person bekommt ein neues, einmal angezeigt. Anfragen verfallen nach sieben Tagen.
- **Anträge:** Vorgesetzte melden Eintritt, Austritt oder Änderung und sehen nur ihre eigenen Anträge. Verwalter
  sehen unter „Anträge“ die eingereichten. Ein Eintritt wird zuerst **angenommen**, erst dann führt „Konto anlegen“ zu
  „Neues Konto“, vorbelegt aus dem Antrag; nach dem Anlegen ist der Antrag erledigt. Rückfrage und Ablehnen nur mit
  Text. Antragsteller bekommen bei Erledigung oder Ablehnung eine Mail. Beim Eintritt kreuzt die Leitung an, was ihre
  Einheit vergibt (Katalog und Funktionspostfächer, wie bei der Eintrittsmeldung); Weiteres steht im Freitext darunter.
  „Rechte wie bei“ schlägt beim Tippen Konten vor (ab zwei Zeichen, nur unter den Einheiten, die die Leitung heute
  leitet; die IT sucht in allen freigegebenen OUs). Mit angekreuzten Positionen öffnet die IT den Vorgang und
  entscheidet je Position. Eintritte aus einer Eintrittsmeldung: siehe unten.
- **Konten ohne Antrag:** in den letzten 90 Tagen angelegte Konten ohne erledigten Eintritt, mit der zuständigen
  Leitung zum Nachfragen.
- **Aufträge:** Was an Dienstleister ging, steht unter „Heute“ und im Konto; abhaken, wenn es erledigt ist.
  Aufträge von Hand (etwa ein neues Funktionspostfach) gehen über Verwaltung › Active Directory.
- **Verlauf** im Konto zeigt, was über OpenExclusa geändert wurde, von wem und warum (Änderungen direkt im AD nicht).
- **Export:** in der Kontenliste „Als CSV exportieren“ (Semikolon, für Excel); der Export steht im Audit-Log.
- **Geschützte Konten** (Raute) zeigt OpenExclusa an, ändert sie aber nie: adminCount=1, Administrator, krbtgt,
  Mitglieder privilegierter Gruppen (auch verschachtelt), das Dienstkonto selbst und die AD-Konten von Personen, die in
  OpenExclusa Admin, Verwalter oder Betreiber sind und sich über das Verzeichnis oder Firmen-Login anmelden (sonst
  könnte ein Verwalter das Kennwort eines Admins setzen und sich als Admin anmelden).
- **Privilegierte Gruppen** vergibt OpenExclusa nie, auch nicht, wenn eine Gruppe in einer freigegebenen OU selbst
  (verschachtelt) Mitglied etwa der Domänen-Admins ist; solche Gruppen erscheinen nicht in der Auswahl.

## Eintrittsmeldung

HR meldet neue Beschäftigte; OpenExclusa gibt die Meldung an die zuständige Leitung, die Leitung kreuzt
die Berechtigungen an, und die IT nimmt jeden Antrag ausdrücklich an, bevor ein Konto entsteht. Aus einer Mitteilung
allein entsteht nie ein Recht.

**Ablauf**

1. **Erfassen** (Mitteilungen › Neue Mitteilung): Name, erster Arbeitstag, Befristung, Stellenbezeichnung,
   Personalnummer, Einheit. Die IT kann im Auftrag erfassen (etwa aus einer Mail) und vermerkt die Quelle.
2. **Prüfen:** Pflichtfelder, Datumsregeln (erster Tag höchstens 60 Tage zurück, zwei Jahre voraus; Befristung danach),
   keine Adressen in Namen. Mögliche **Dubletten** (gleiche Personalnummer, oder gleicher Name mit Beginn höchstens
   31 Tage auseinander) halten an.
3. **Zuordnen:** Von der Einheit aufwärts ist die erste Ebene zuständig, die heute eine Leitung mit aktivem Konto hat
   (gibt es heute keine, die zum ersten Arbeitstag). Alle Leitungen dieser Ebene bekommen eine Mail mit Link.
4. **Formular der Leitung** (Anträge › Berechtigungen wählen): Die Angaben von HR stehen fest. Darunter die
   Grundausstattung der Vorlage und die **wählbaren Berechtigungen** der eigenen Einheiten als Kästchen, dazu
   **Sonderwünsche** mit Begründung. Die Personalnummer sieht die Leitung nicht. Einreichen, nach oben abgeben oder an
   die IT zurückgeben („nicht zuständig“, „Daten falsch“).
5. **IT** (Anträge › Vorgang): je Position `=` schon in der Vorlage, `+` darüber hinaus, `!` Sonderwunsch oder Problem
   (Gruppe fehlt, außerhalb der Freigaben, privilegiert). Jede Position annehmen oder mit Notiz streichen;
   Sonderwünsche brauchen den Vermerk der Zustimmung und können eine Gruppe bekommen. Dann **Annehmen**,
   **Rückfrage** oder **Ablehnen**; interne Notizen sieht nur die IT.
6. **Konto anlegen:** aus einem angenommenen Antrag, vorbelegt mit Vorlage und angenommenen Positionen. Der Antrag
   schließt sich mit dem Konto, auch wenn das Anlegen auf eine zweite Person wartet (Vier-Augen). Das
   Eintrittsprotokoll nennt Mitteilung, Quelle, wer erfasst, eingereicht und angenommen hat, angenommene und
   gestrichene Positionen und die Personalnummer.

**Zu klären** (Mitteilungen, Stapel der IT): Einheit unbekannt, keine Leitung eingetragen, mögliche Dublette (beide
nebeneinander: „dieselbe Person, verwerfen“ oder „andere Person, zuordnen“), Freigabe durch die IT eingestellt, von
der Leitung zurückgegeben. Zuordnen, verwerfen (mit Grund) oder stornieren. Hat die Einheit keine Leitung, kann die IT
die Mitteilung auch **an eine Person weiterleiten** (siehe unten).

**Aus einer Datei** (Mitteilungen › Aus Datei): Wer die Maske benutzen darf, kann mehrere Eintritte auf einmal
melden.

1. **Datei:** CSV mit einer Zeile je Person, aus der Tabellenkalkulation über „Speichern unter“ › CSV. Trennzeichen
   Semikolon, Komma oder Tabulator, Zeichensatz UTF-8 oder Windows-1252; beides erkennt OpenExclusa und zeigt es an,
   beides lässt sich ändern. Höchstens 1 MB, 500 Zeilen, 40 Spalten, 500 Zeichen je Zelle. Excel-Dateien (`.xlsx`)
   liest OpenExclusa nicht. „Vorlage herunterladen“ liefert eine Datei mit den üblichen Überschriften.
2. **Spalten zuordnen:** je Feld eine Spalte; Vorname, Nachname und erster Arbeitstag sind Pflicht. OpenExclusa
   schlägt die Zuordnung aus den Überschriften vor und merkt sich die zuletzt benutzte je Mandant. Datum als
   `TT.MM.JJJJ` oder `JJJJ-MM-TT`; zweistellige Jahre und die Tageszahlen der Tabellenprogramme sind ein Fehler der
   Zeile.
3. **Vorschau:** je Zeile steht mit Zeichen und Wort da, was geschieht: wird angelegt und der Leitung zugewiesen;
   wird angelegt und geht nach „Zu klären“ (mit Grund); Fehler (mit Feld). Zeilen mit Fehler lassen sich nicht
   importieren, die übrigen einzeln ab- und anwählen.
4. **Import:** Jede Zeile wird wie eine Eingabe in der Maske geprüft und angelegt, mit derselben Dublettenprüfung und
   derselben Zuordnung zur Leitung; „Freigabe jeder Mitteilung durch die IT“ gilt auch hier. Scheitert eine Zeile,
   stehen die anderen trotzdem; das Ergebnis nennt je Zeile die Nummer der Mitteilung oder den Grund. Die IT sieht an
   der Mitteilung „Datei …, Zeile …“ als Quelle.

Die **Einheit** einer Zeile erkennt OpenExclusa zuerst über eine **Kennung** (Mitteilungen › Kennungen für Einheiten:
was HR in seinen Listen schreibt, etwa „40“ oder eine Kostenstelle; Admins und Verwalter pflegen sie), dann über den
Namen der Einheit, wenn er genau einmal vorkommt. Sonst bleibt die Angabe als Text stehen und die Mitteilung geht mit
„Einheit unbekannt“ nach „Zu klären“.

Die Datei selbst wird **nicht gespeichert**, auch nicht im Audit-Log; dort stehen je Import nur bereinigter
Dateiname, Prüfsumme und die Zahlen. Wird dieselbe Datei noch einmal gewählt, warnt OpenExclusa mit dem Datum des
letzten Imports; was schon erfasst ist, landet dann als mögliche Dublette in „Zu klären“. Der Inhalt der Zellen ist
Text und bleibt Text.

**Text einfügen** (in der Maske): Zeilen der Form „Feld: Wert“, etwa aus einer Mail, füllen die Maske vor
(`Vorname: Lena`, `Eintritt: 01.03.2027`, `Abteilung: 40` …, deutsch oder englisch). OpenExclusa zeigt, was es
übernommen und was es übergangen hat. Gespeichert wird erst mit „Mitteilung erfassen“.

**An eine Person weiterleiten** (IT): Im Vorgang bei der Leitung („Weiterleiten“ › „eine Person“) und bei „Zu klären:
keine Leitung“ sucht die IT unter den Konten mit einer Rolle im Mandanten (Name oder Mail) und nennt einen Grund. Die
Person bekommt dieselbe Mail wie eine Leitung, sieht und bearbeitet genau diesen einen Vorgang unter „Anträge“ und
bekommt sonst kein Recht dazu. Die Leitung der Einheit bleibt daneben zuständig.

**Fristen:** Die Leitung hat ab Zuordnung fünf Tage, höchstens bis sieben Tage vor dem ersten Arbeitstag (sonst bis
morgen, „eilig“). Danach höchstens zwei Erinnerungen im Abstand von drei Tagen, dann geht der Vorgang einmal je Ebene
an die nächsthöhere Leitung (Kopie an die IT). Ohne höhere Leitung bleibt er überfällig auf „Heute“.

**Einrichten (Admin):** HR-Gruppe der Rolle „HR“ zuordnen; Leitungen der Einheiten eintragen
(Stellvertretung als zweite Leitung mit Zeitraum); unter Mitteilungen die **wählbaren Berechtigungen je Einheit**
anlegen (je Eintrag eine Gruppe aus einer OU mit Freigabe „Ändern“, nie privilegiert) und Funktionspostfächern eine
Einheit geben; die **Einstellungen** prüfen: Freigabe jeder Mitteilung durch die IT, Eintritte ohne Mitteilung, Fristen,
Weitergabe, Löschfristen. Mails an Leitungen lassen sich unter Verwaltung › Mail abschalten.

**Link in der Mail:** führt zum Vorgang im richtigen Mandanten und verlangt die normale Anmeldung; er ist kein
Schlüssel. Wer nicht zuständig ist, sieht „nicht gefunden“.

**Löschfrist:** Mitteilungen verlieren 90 Tage nach Abschluss ihren Inhalt (verworfene und stornierte nach 30), Anträge
nach 12 Monaten Namen und Freitexte; Nummer, Zustand, Einheit und Konto-ID bleiben, der Nachweis liegt im Protokoll.
Die Frist gilt auch für Anträge aus der Zeit vor 0.10.0.

**Grenzen:** Eingang über die Maske und aus einer CSV-Datei (kein Postfach-Abruf, keine Schnittstelle für
das DMS, keine Excel-Dateien); Zustimmung fremder Einheiten nur als Vermerk der IT; Vertretung pflegt der Admin; „Leitung aus dem Verzeichnis
aufnehmen“ fehlt noch; zuständige Ebenen hängen an gespeicherten DNs (nach einer Umbenennung im AD die Leitung neu
speichern).

## Protokolle, DMS und Ticketsystem

Zu jedem Eintritt, Wechsel und Austritt entsteht ein **Protokoll** als PDF: wer, was, wann, in welcher OU, welche
Gruppen dazu oder weg, welche Aufträge an Dienstleister gingen, Grund, bei vier Augen beide Personen, bei einem
Antrag dessen Nummer. Geplante Vorgänge bekommen ihr Protokoll, wenn sie laufen. Kennwörter stehen nie darin. Jedes
PDF trägt eine Prüfsumme (SHA-256) seines Inhalts.

- **Protokolle** (linke Leiste): suchen nach Name, Anmeldename, Personalnummer, Ticket oder Nummer, filtern nach
  Vorgang und Stand, PDF herunterladen. Im Konto stehen die Protokolle dieses Kontos. Lesen dürfen Admins,
  Verwalter und Leser des Mandanten.
- **Nachtragen:** Ticket und Personalnummer lassen sich ändern, bis das Protokoll im DMS liegt. Deshalb wartet die
  Ablage zehn Minuten; „Jetzt ans DMS“ schickt sofort.
- **DMS:** Ablage über die DMS-App-API: erst die Datei, dann das
  Dokument mit Kategorie und Eigenschaften. Die DMS-Admins legen einen technischen Benutzer mit API-Schlüssel an,
  nennen die Repository-ID und ordnen die Quelle (Voreinstellung `/openexclusa/protokolle`) einer Kategorie und den
  Eigenschaften zu. In OpenExclusa steht unter „Zuordnung der Eigenschaften“, welches Feld (Personalnummer,
  Anmeldename, Vorgang, Stichtag, Ticket …) in welche Eigenschaft geht.
- **Ticketsystem (OpenPforte):** In OpenPforte unter Verwaltung › Schnittstellen einen API-Schlüssel mit dem Recht
  „Tickets anlegen“ erzeugen. OpenExclusa legt für die gewählten Vorgänge sofort ein Ticket mit Zusammenfassung und
  Link zum Protokoll an und trägt die Ticketnummer ins Protokoll (und damit ins DMS) ein.
- **Schlüssel und Netz:** API-Schlüssel liegen verschlüsselt und werden nie angezeigt; ändert sich die Adresse,
  verfällt der Schlüssel. Beide Ziele müssen in der Netzfreigabe des Betreibers liegen (Verwaltung › Installation).
  Eigene CA als PEM ist möglich, Weiterleitungen folgt OpenExclusa nicht.
- **Geräte beim Austritt (OpenInventar):** Ist OpenInventar angebunden, fragt OpenExclusa beim Austritt, welche Geräte
  die Person noch hat, und schreibt sie ins Protokoll und ins Ticket („noch nicht zurück: NB-0042 …“). Ist OpenInventar
  nicht erreichbar, läuft der Austritt trotzdem; das Protokoll sagt, warum die Geräte fehlen.
- **Fehler:** Klappt die Übergabe nicht, versucht OpenExclusa es mit wachsendem Abstand wieder, bis zu zwölf Mal;
  danach steht „aufgegeben“, und „Doch ans DMS“ oder „Ticket erneut versuchen“ startet neu. Der Stand steht in der Liste und im Protokoll.

## Verbund

Unter **Verwaltung › Verbund** verbinden Admins OpenExclusa mit OpenPforte, OpenInventar und OpenChronik, ohne Adresse,
Zertifikat und Schlüssel abzutippen. OpenExclusa stellt den Antrag; bestätigt wird in beiden Programmen, mit frischem Code
aus der App. Ablauf, Dateiformat und Befehl stehen in `docs/verbund.md`.

| Art | Fragt bei | Was OpenExclusa danach darf |
| --- | --- | --- |
| `tickets-person` | OpenPforte | was dort einzeln bestätigt wird: Tickets zu einer Person sehen, Tickets anlegen |
| `geraete-person` | OpenInventar | Geräte einer Person sehen |
| `wissen-lesen` | OpenChronik | Wissen suchen und lesen, soweit die dort gewählte Stufe reicht |

- Das Ergebnis steht unter Verwaltung › Active Directory › Anbindungen und lässt sich dort weiter einstellen (etwa, bei
  welchen Vorgängen Tickets entstehen). Vorhandene Anbindungen überschreibt der Verbund nie.
- **Umschalter:** Ist OpenExclusa mit dem Einrichter installiert, kann er ein Menü mit den anderen Programmen vorschlagen. Es
  enthält nur Verweise und erscheint nach dem Bestätigen oben in der Kopfleiste. Das Verzeichnis schlägt er hier nie vor:
  OpenExclusa verwaltet es und braucht ein eigenes Konto mit eigenen Rechten.
- Die Netzfreigabe bestätigt der Betreiber mit einem Haken; aufgenommen werden nur die Adressen dieses einen Programms.
- **Prüfen** fragt das andere Programm. **Trennen** entfernt Adresse und Schlüssel hier sofort; bitte auch dort trennen.
- OpenExclusa selbst bietet keine Schnittstelle an: Kein anderes Programm bekommt hier einen Schlüssel.

## Personenakte

Im Konto unter **Personenakte** steht auf Knopfdruck, was die anderen Programme über die Person wissen, live
abgefragt über die objectGUID; gespeichert wird davon nichts.

- **Geräte (OpenInventar):** was die Person hat und hatte, noch ausgegebene zuerst. Schlüssel in OpenInventar mit
  „Darf Personen abfragen“.
- **Tickets (OpenPforte):** Tickets, die sich auf die Person beziehen (bei Eintritt und Austritt setzt OpenExclusa den
  Bezug, in OpenPforte lässt er sich von Hand setzen). **Nicht** die Tickets, die die Person selbst gemeldet hat: Die
  zeigen, wie oft und womit sich jemand an die IT wendet, und gehören nicht in eine Akte. Schlüssel in OpenPforte mit
  „Tickets anlegen“ und „Tickets zu einer Person lesen“.
- **Anleitungen (OpenChronik):** Seiten zum Suchtext (Vorgabe `{einheit}`, auch `{abteilung}`). Ans Wiki gehen keine
  Namen.
- **Wer:** nur Admins und Verwalter, nicht Leser. **Jedes Öffnen** steht im Audit-Log (`ad.personenakte.angesehen`);
  ohne Eintrag zeigt OpenExclusa die Akte nicht.
- **Löschfrist:** Nach dem Austritt verlieren die Protokolle einer Person nach der eingestellten Frist (Vorgabe 12
  Monate) Namen, Anmeldename, Personalnummer und Inhalt; Nummer, Vorgang, Stichtag, Einheit und die Verweise ins DMS
  und Ticketsystem bleiben. Wer wieder eingetreten ist, bleibt verschont. Das DMS behält seine Ablage, das Audit-Log
  bleibt unverändert.
- Ob eine solche Sicht die Mitbestimmung oder den Datenschutz betrifft, klärt die Organisation vor dem Einschalten.

## Mail

Der Betreiber trägt den Mail-Server ein (Verwaltung › Installation; nur TLS oder STARTTLS mit gültigem Zertifikat)
und schickt eine Testmail. Admins stellen je Mandant Absendername und Antwortadresse ein und können die Vorlagen
(Deutsch und Englisch) anpassen. Platzhalter wie `{name}` oder `{anmeldename}` sind je Vorlage festgelegt; unbekannte
lehnt OpenExclusa ab. Mails gehen über den Postausgang: Ist der Server nicht erreichbar, versucht OpenExclusa es
später wieder (bis zu acht Mal). Der Postausgang ist unter Verwaltung › Mail zu sehen. Kennwörter stehen nie in
einer Mail.

## Erscheinungsbild

Verwaltung › Erscheinungsbild: Name, Logo (SVG oder PNG), Markenfarbe, Leiste, Schrift (auch eine eigene als WOFF2),
Siegel, Hinweis und Bild auf der Anmeldeseite, Favicon, Text der Fußzeile, Name in Mails, Knopffarbe. Im
**Feinschliff** lässt sich jeder Wert einzeln setzen: jede Farbe für hell und dunkel (auch die Zustandsfarben),
Schriftgrößen, Abstände und Rundungen. OpenExclusa rechnet die Farben, misst alle Kontraste und lehnt ab, was schlecht
lesbar wäre oder Zustände (grün, gelb, rot) verwechselbar macht. Freies CSS gibt es nicht. Der Link „Über
OpenExclusa“ mit Lizenz und Quellcode bleibt immer. Der Betreiber setzt eine Vorgabe für die
Installation und kann einzelne Felder sperren; Speichern, Einspielen, Zurückholen und Zurücksetzen dieser Vorgabe
verlangen den aktuellen Code aus der App. Jede Änderung steht im Audit-Log; die letzten zehn Fassungen lassen
sich zurückholen. Export und Import als `erscheinungsbild.json` mit Prüfsumme.

## Installation (Betreiber)

Verwaltung › Installation: Mail-Server, Netzfreigabe, Zwei-Faktor-Regel, Adresse und HTTPS-Zertifikat (eigene Wurzel,
erneuert sich selbst, oder eigenes Zertifikat hochladen), **Betriebsart** (HTTPS durch OpenExclusa oder hinter einem
Reverse Proxy mit vertrauten Proxies), Anker der Audit-Kette. Heikle Änderungen verlangen den aktuellen Code aus der
App. Nach einer neuen Adresse oder Betriebsart startet der Dienst neu.

**Sicherung (nur mit Docker):** täglich zur eingestellten Uhrzeit, so viele wie eingestellt, auf Wunsch mit
Hauptschlüssel; „Jetzt sichern“; Liste der letzten Sicherungen mit Zustand, Datei und Größe. Vor jedem Update mit
neuen Migrationen sichert OpenExclusa von selbst. Ohne Rückmeldung des Datenbank-Containers seit drei Minuten steht
dort ein Hinweis. Zurückspielen geht auf dem Docker-Host (Befehle stehen auf der Seite). Unter systemd gibt es die Seite
nicht; dort sichert man wie in `installation.md`, Schritt 4.

## Was der Schutz erkennt und was nicht

OpenExclusa ändert geschützte Konten nicht: kein Kennwort, kein Entsperren, keine Angaben, kein Wechsel, kein
Austritt, gleich mit welcher Rolle. Geschützte Gruppen vergibt es nicht. Die Prüfung sitzt an einer Stelle,
unmittelbar vor jedem Schreiben ins Verzeichnis, und gilt für jeden Weg: Anlegen, Pflege, Vorlagen, Katalog und
Positionen einer Mitteilung, Wechsel, Austritt, Funktionspostfächer, geplante Vorgänge und die Ausführung nach einer
Vier-Augen-Freigabe. Was dabei abgelehnt wird, steht mit Grund in der Meldung und im Audit-Log.

**Von selbst erkennt OpenExclusa** (die Seite Verwaltung › Active Directory › Schutz zählt je Merkmal die Konten in
den freigegebenen OUs):

- Konten, die das AD selbst schützt (`adminCount`), Administrator und krbtgt;
- Mitglieder (auch verschachtelt und über die primäre Gruppe) der Gruppen mit fester Kennung: Domänen-, Schema- und
  Organisations-Admins, Administratoren, Konten-, Server-, Druck- und Sicherungs-Operatoren, Richtlinien-Ersteller,
  Schlüssel-Admins, Domänencontroller, Hyper-V-Administratoren;
- Mitglieder von DnsAdmins und der Exchange-Gruppen „Organization Management“, „Exchange Trusted Subsystem“ und
  „Exchange Windows Permissions“ (erkannt am Anmeldenamen der Gruppe);
- Dienstkonten (gesetzter `servicePrincipalName`) und Konten mit Delegierung (`userAccountControl`,
  `msDS-AllowedToDelegateTo`);
- Konten, die am Domänenkopf das Recht `DS-Replication-Get-Changes-All` haben, selbst oder über eine Gruppe. Ist die
  Zugriffsliste des Domänenkopfs für das Dienstkonto nicht lesbar, steht das in der Rechteprüfung; die anderen
  Merkmale gelten weiter;
- Gruppen, die in OpenExclusa eine Rolle vergeben (Verwaltung › Verzeichnis), und was verschachtelt in ihnen liegt:
  Sie werden nicht vergeben und nicht entfernt, und ihre Mitglieder sind geschützt, auch wenn sie sich noch nie an
  OpenExclusa angemeldet haben;
- Konten von Personen, die in OpenExclusa Konten verwalten oder Betreiber sind, und das Dienstkonto selbst.

**Die Schutzliste** ergänzt das um alles, was nur das Haus kennt: Gruppen, einzelne Konten und ganze
Organisationseinheiten, gesucht im Verzeichnis und gespeichert über die objectGUID (Umbenennen und Verschieben ändern
nichts) mit einem Grund. Geschützt ist ein Konto, das selbst eingetragen ist, in einer eingetragenen OU liegt oder
Mitglied einer eingetragenen Gruppe ist. Eingetragene Gruppen, Gruppen in ihnen und Gruppen in eingetragenen OUs
werden nicht vergeben und nicht entfernt; in eine eingetragene OU legt OpenExclusa nichts an und verschiebt nichts.
Nur Admins pflegen die Liste. Ein Untermandant erbt die Einträge von oben und kann nur eigene ergänzen.

**Entfernen ist nicht von selbst harmlos:** Aus „Protected Users“, aus Gruppen mit Rechten in OpenExclusa und aus
Gruppen der Schutzliste nimmt OpenExclusa niemanden, auch nicht beim Austritt mit „Gruppen entfernen“ (die
Mitgliedschaft bleibt und steht im Ergebnis). Die Mitgliedschaft in „Protected Users“ allein macht ein Konto nicht
zu einem geschützten Konto.

**Nicht von selbst erkennt OpenExclusa:**

- Rechte über einzelne Einträge in Zugriffslisten, außer dem Replikationsrecht am Domänenkopf (etwa „Kennwort
  zurücksetzen“ auf einer OU mit Admin-Konten, Schreibrechte auf Gruppenrichtlinien, Rechte an AdminSDHolder);
- eigene Admin-Gruppen des Hauses (lokale Administratoren auf Servern, Bearbeiter von Gruppenrichtlinien, Admins
  einer Fachanwendung), solange sie nicht auf der Schutzliste stehen;
- umbenannte Gruppen ohne feste Kennung (DnsAdmins und die Exchange-Gruppen erkennt OpenExclusa nur am Namen) und
  Gruppen anderer Produkte mit weitreichenden Rechten.

**Empfehlung:** Rollengruppen von OpenExclusa, Dienstkonten und Admin-Gruppen in keine freigegebene OU legen. Was
dort trotzdem liegen muss, gehört auf die Schutzliste. Der Schutz ist die zweite Linie; die erste ist, was das
Dienstkonto im Verzeichnis darf (Rechteprüfung, `tools/ad/rechte-delegieren.ps1`).

**Anmeldename und Mail-Adresse:** Andere Programme ordnen Konten darüber zu. Als UPN-Endung lässt OpenExclusa nur den
Namen der Domäne, die Endungen der Gesamtstruktur und die der Ziel-OU zu (beim Anlegen, beim Wechsel und in
Vorlagen); eine Vorlage mit einer Endung, die das Verzeichnis nicht mehr kennt, bleibt gespeichert, ist
gekennzeichnet und lässt sich erst nach der Berichtigung anwenden. Mail-Adressen schreibt es nur aus den
Mail-Domänen der Anbindung.

## Sicherheit

- **Drosselung:** zu viele Änderungen in kurzer Zeit werden abgewiesen (Voreinstellung 20 je Minute, 200 je
  Stunde, einstellbar). Anträge, Aufträge und Vorschläge für Anmeldenamen sind fest begrenzt.
- **Anker der Audit-Kette:** Der Betreiber lädt unter Verwaltung › Installation einen Anker herunter (Nummer und
  Hash des letzten Eintrags, mit Prüfsumme und Signatur) und legt ihn außerhalb ab. Später zeigt die Prüfung (in der
  Oberfläche oder mit `openexclusa audit-pruefen -anker datei -schluessel /etc/openexclusa/schluessel`), ob das
  Audit-Log bis dahin unverändert ist. Wer die Datenbank als Eigentümer ändern kann, könnte die Kette neu rechnen; der
  Anker außerhalb verrät das.

## Was im Audit-Log steht

`ad.konto.entsperrt`, `ad.konto.kennwort_gesetzt`, `ad.konto.deaktiviert`, `ad.konto.aktiviert`, `ad.konto.angelegt`,
`ad.konto.geaendert` (alte und neue Werte), `ad.konto.ablauf_gesetzt`, `ad.konto.gruppe_hinzu|gruppe_weg`,
`ad.konto.wechsel`, `ad.konto.austritt` (auch automatisch, im Namen der planenden Person), `ad.konto.gruppe_weg` mit `befristet_bis` (Ende einer Befristung), `ad.vorgang.geplant|abgebrochen`,
`ad.konto.fehlgeschlagen.*` (mit Grund, auch wenn der Schutz ablehnt), `ad.schutz.eingetragen|entfernt`,
`ad.maildomaene.eingetragen|entfernt`, `ad.freigabe.warnung_bestaetigt`,
`ad.rolle.angelegt|geaendert|entfernt|zugewiesen|entzogen`, `ad.gruppe.besitzer_eingetragen|besitzer_entfernt`, `ad.gruppe.anfrage_gestellt|genehmigt|erledigt|fehler|abgelehnt|zurueckgezogen|abgelaufen`, `ad.gruppe.angelegt|fehlgeschlagen|berechtigt|entzogen|praefix`,
`ad.vier_augen.beantragt|ausgefuehrt|abgelehnt|abgelaufen|fehler`, `ad.drosselung`, `ad.sicherheit.geaendert`,
`ad.namensregel.geaendert`, `ad.leitung.*`, `ad.vorlage.*`, `ad.dienstleister.*`, `ad.auftrag.*`, `ad.postfach.*`,
`ad.konten.export`, `antrag.gestellt|bei_leitung|offen|rueckfrage|angenommen|erledigt|abgelehnt|zurueckgezogen|weitergeleitet|eskaliert`,
`mitteilung.erfasst|zu_klaeren|zugeordnet|berichtigt|verworfen|storniert|anonymisiert|einstellungen`, `mitteilung.import`,
`mitteilung.kennung.eingetragen|entfernt`, `ad.katalog.*`, `mail.*`, `erscheinungsbild.*`,
`ad.konto.fehlgeschlagen.<aktion>` (mit Fehler), `ad.freigabe.angelegt|geaendert|entfernt`, `ad.anbindung.gesetzt`,
`verbund.*` (Antrag, Bestätigung, Trennen), `ad.anbindung.geaendert` (DMS und Ticketsystem, ohne Schlüssel), `ad.protokoll.angelegt|dms|ticket|anonymisiert`, `ad.personenakte.angesehen`;
jeweils mit Person, Konto (DN, Anmeldename, objectGUID) und Grund. Kennwörter stehen nie darin.
