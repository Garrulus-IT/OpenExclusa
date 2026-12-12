# Klick-Demo

Die Klick-Demo ist das echte OpenExclusa im Browser, kein Nachbau:

- **Server:** derselbe Go-Code wie im Programm, als WebAssembly übersetzt (`cmd/openexclusa-demo`). Er beantwortet die Anfragen, die ein Service Worker abfängt.
- **Datenbank:** PostgreSQL als [PGlite](https://pglite.dev) (Apache-2.0), mit denselben Migrationen, Funktionen und Zeilenrichtlinien (RLS). Der Server arbeitet wie im Betrieb als Rolle in `openexclusa_app`.
- **Oberfläche:** derselbe Build aus `web/`.
- **Active Directory:** Statt eines Domänencontrollers antwortet ein kleines AD im Speicher (`internal/demoad`): LDAP über
  TLS mit eigener Demo-CA, die erfundene „Beispiel GmbH“ mit OUs, Gruppen, gut zwanzig Konten, einem Dienstkonto mit
  delegierten Rechten und geschützten Konten (Domänen-Admins). Für den Schutz: die Gruppe „OpenExclusa-Admins“, die in
  der Demo die Rolle Admin vergibt (Mitglied Tom Dachs, nie angemeldet), das Dienstkonto „svc-zeiterfassung“ mit SPN
  mitten unter den Mitarbeitenden, das Sammelkonto „werkstatt-pc“ auf der Schutzliste, ein Konto in „Protected
  Users“ und ein Konto mit Replikationsrecht. Sam Service (First Level) scheitert an allen (Test in
  `pruefen.test.mjs`). Der Server spricht es über dieselben Wege an wie ein
  echtes AD (`internal/ad`, `internal/verzeichnis`); nur das Wählen ins Netz ist ersetzt. Sein Stand liegt in der
  Datenbank (Tabelle `demo.verzeichnis`) und bleibt mit ihr erhalten.
- **Eigene Rolle:** Emil Empfang hat die Rolle Leser und dazu die eigene Rolle „Empfang“: entsperren und Kennwort
  setzen, sonst nichts. Die Gruppe „OE-Empfang“ ist aus OpenExclusa angelegt und derselben Rolle zugeordnet; seitdem
  nimmt OpenExclusa dort niemanden mehr auf.
- **Gruppen:** Unter „Gruppen“ zeigt jede Gruppe, wer Zugriff hat; am Konto steht unter „Alle Gruppen mit Weg“,
  warum. Leere und ungenutzte Gruppen sind gekennzeichnet.
- **Besitzer:** Eva Fuchs besitzt die Gruppe „CRM Benutzer“. Sam Service hat Lea Amsel dafür angefragt; Eva stimmt unter
  „Anträge“ zu, dann nimmt OpenExclusa Lea im Namen von Sam auf.
- **Rezertifizierung:** Die Runde „Quartal 4“ läuft. Eva Fuchs entscheidet unter „Anträge“ je Mitgliedschaft ihres
  Vertriebs „Behalten“ oder „Entfernen“; Sam Service führt die Entfernungen auf „Heute“ aus.
- **Berechtigungsantrag:** Eva Fuchs hat für Mira Specht den „Zugang von unterwegs (VPN)“ aus dem Katalog beantragt;
  Sam Service genehmigt ihn auf „Heute“, dann nimmt OpenExclusa Mira mit Sams Rechten auf.
- **Verteiler:** „Verteiler Vertrieb“ (vertrieb@beispiel.example) lässt sich unter „Gruppen“ pflegen: Konto suchen,
  aufnehmen, unmittelbare Mitglieder entfernen.
- **Befristung:** Beim Hinzufügen einer Gruppe lässt sich ein letzter Tag eintragen; die Befristung steht dann unter
  „Vorgänge“ am Konto.
- **Import:** Pia Personal (HR) lädt unter Mitteilungen › „Aus Datei“ eine CSV-Datei hoch; die Kennungen „40“
  (Vertrieb) und „T-10“ (Technik) führen zur Einheit. Für die Technik ist keine Leitung eingetragen: Die Mitteilung
  dazu liegt unter „Zu klären“, Sam Service kann sie an eine Person weiterleiten.

Nichts verlässt den Browser. Vom Webserver kommen nur die Dateien unter `/_demo/` und `/demo-sw.js`. Der Stand (Datenbank mit Beispiel-AD, Anmeldung) bleibt in IndexedDB, bis jemand in der Leiste „Zurücksetzen“ wählt.

## Bauen

```sh
cd demo
npm ci
node bauen.mjs --basis=/openexclusa/demo   # alles, etwa eine Minute
node bauen.mjs --basis=/openexclusa/demo --nur-dateien   # Daten behalten, nur Code neu
```

Braucht Go und Node wie das Programm. Ablauf:

1. Die Oberfläche wird gebaut.
2. Das Programm (für diesen Rechner) migriert eine PGlite-Datenbank über einen lokalen Socket und richtet sie ein (Hauptmandant „Beispiel GmbH“, Alex Admin als Betreiber).
3. `openexclusa-demo anlegen` erzeugt das Beispiel-AD und seine Zertifikate; der Stand kommt in `demo.verzeichnis`.
4. `openexclusa-demo starten` ist der Server der Demo mit HTTP statt Service Worker. Über die API entstehen die Personen (Alex Admin, Sam Service, Robin Prüfer, Eva Fuchs, Pia Personal, Emil Empfang, alle mit zweitem Faktor), die Anbindung, Freigaben, Vorlagen (eine mit späterem Stichtag), eine Leitung, Vier-Augen für Austritte, ein Dienstleister, zwei Funktionspostfächer, ein Antrag, ein geplanter Wechsel und ein Austritt, der auf die zweite Person wartet. Daten relativ zum Tag des Baus.
5. Der Stand der Datenbank wird gespeichert (`_demo/daten.tar.gz`), dazu kommen der Server als WebAssembly, PGlite und der Service Worker.

Ergebnis in `demo/ausgabe/`, etwa 14 MB. Die großen Dateien liegen schon gepackt vor, der Service Worker entpackt sie
(`DecompressionStream`); die Größe hängt damit nicht davon ab, ob der Webserver komprimiert. Die Datenbank ist vorher
verdichtet (ohne Vorlagen-Datenbanken, `VACUUM FULL`, frisches WAL).

| Pfad | Inhalt |
| --- | --- |
| `demo-sw.js` | Service Worker (gebündelt, mit PGlite) |
| `_demo/openexclusa.wasm.gz` | Server |
| `_demo/daten.tar.gz` | Datenbank mit Beispieldaten |
| `_demo/pglite/` | PostgreSQL als WebAssembly (`*.gz`) |
| `_demo/demo.json` | Version, Personen, Demo-Schlüssel (alles erfunden, schützt nichts) |
| `index.html`, `_demo/start.html`, `hilfe.js` … | Startseite und Leiste der Demo (Deutsch oder Englisch nach der Sprache des Browsers) |

**Für das iPhone:** Safari hat im Service Worker wenig Stapel. PGlite läuft deshalb erst nach einem leeren Mikrotask
(`quelle/kern.js`), und die Website baut die Demo mit einer Go-Toolchain, in der `regexp` Wiederholungen wie
`x{0,251}` flach statt verschachtelt übersetzt (gleiche Treffer; Skript `werkzeuge/demo-handy/go-handy.py` im
Repository der Website). Mit der gewöhnlichen Toolchain gebaut, startet die Demo auf dem iPhone nicht.

## Ansehen und prüfen

```sh
node zeigen.mjs           # http://localhost:8099/openexclusa/demo/
npm run pruefen           # Tests der Demo (Chrome)
```

Der Rundgang der Oberfläche (hell/dunkel, Desktop/Handy, axe) läuft auch gegen die Demo:

```sh
cd ../web
OE_URL=http://localhost:8099 OE_EMAIL=alex.admin@beispiel.example OE_PASSWORT=demo-passwort-2026 \
OE_TOTP=$(node -p 'require("../demo/ausgabe/_demo/demo.json").personen[0].geheimnis') OE_CHROME=/pfad/zu/chrome \
OE_SEITEN=/,/konten,/eintritt,/organisation,/antraege,/verwaltung/ad,/verwaltung/mail,/ueber node e2e/rundgang.mjs
```

## Ausliefern

`--basis` ist der Pfad, unter dem die Demo liegt, etwa `/openexclusa/demo` auf `garrulus.de` (ohne Angabe: die Wurzel
einer eigenen Domain). Der Server in der Demo bekommt ihn als Basis-Pfad wie im Betrieb (`OPENEXCLUSA_BASIS_URL` mit
Pfad), der Service Worker gilt nur für diesen Pfad. Der Rest der Website bleibt unberührt.

Der Webserver liefert `demo/ausgabe/` unter dem Pfad statisch aus (auf der Website: `public/openexclusa/demo/`).
Er braucht dafür:

- `Content-Type: application/wasm` für `.wasm` (Caddy und die meisten Server tun das von selbst);
- eine Content-Security-Policy, die `'wasm-unsafe-eval'` für Skripte erlaubt (die Website hat das schon für die Suche);
- empfohlen: unbekannte Pfade unter dem Pfad → `_demo/start.html`. Ohne das funktioniert der Einstieg über
  `/openexclusa/demo/` trotzdem, nur ein direkter Link tief in die Demo zeigt beim allerersten Besuch die 404-Seite.

Beispiel für Caddy:

```
handle /openexclusa/demo/* {
	try_files {path} /openexclusa/demo/_demo/start.html
	file_server
}
```

## Grenzen

- **Anmelden über AD oder Firmen-Login:** Die Anmeldung an OpenExclusa über das Verzeichnis ist nicht eingerichtet, Firmen-Login geht nicht (keine Verbindung nach draußen).
- **Mail:** Es gibt keinen SMTP-Server. Benachrichtigungen und Aufträge landen im Postausgang (Verwaltung › Mail) und bleiben dort.
- **Das Beispiel-AD** kennt nur, was OpenExclusa benutzt. Rechte sind vereinfacht: Das Dienstkonto darf unter „Mitarbeitende“ und „Gruppen“ schreiben, sonst nur lesen. Kennwortrichtlinie: mindestens 8 Zeichen, drei von vier Zeichenarten. Fünf Fehlversuche sperren ein Konto.
- **Rollen der Datenbank:** PGlite hat nur eine Sitzung. Die Rolle des Servers ist deshalb Mitglied von `openexclusa_app` und `openexclusa_dienst`; die Trennung der beiden Rollen, die das Programm im Betrieb verlangt, gilt in der Demo nicht. Die Mandantentrennung über RLS gilt.
- **Mehrere Personen gleichzeitig:** Jeder Browser hat seine eigene Demo. Gleichzeitiges Schreiben lässt sich mit zwei Tabs desselben Browsers ausprobieren.
- **Die Datenbank:** PGlite ist PostgreSQL in einer neueren Hauptversion als im Betrieb (19 statt 16). Die Migrationen laufen unverändert.
- **Browser:** Chrome lädt Links mit `download`-Attribut am Service Worker vorbei; `hilfe.js` holt sie deshalb selbst. Liest der Browser keine Cookies im Service Worker (Cookie Store API), bleibt die Wahl hell/dunkel nur bis zum Neuladen.
