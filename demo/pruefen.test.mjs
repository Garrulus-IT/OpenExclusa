// SPDX-License-Identifier: AGPL-3.0-only

// Prüft die gebaute Klick-Demo (demo/ausgabe) im echten Chrome:
//   - Startseite, Leiste, Anmelden über die Leiste
//   - Rechte wie im Betrieb (RLS in der Datenbank im Browser)
//   - Konto im Beispiel-AD entsperren, Austritt mit zweiter Person bestätigen
//   - Stand bleibt nach einem Neustart des Service Workers (Datenbank,
//     Beispiel-AD, Anmeldung)
//   - Zurücksetzen
//   - Außer den Dateien der Demo geht keine Anfrage an den Webserver.
// Die Browser-Tests der Oberfläche (web/e2e) laufen zusätzlich gegen die Demo,
// siehe LIESMICH.md.
//
// Aufruf aus demo/ nach node bauen.mjs: npm run pruefen
// OPENEXCLUSA_E2E_CHROME: Chrome oder Chromium (Voreinstellung /usr/bin/google-chrome)

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { chromium } from "playwright-core";
import { BASIS, starte } from "./zeigen.mjs";

const PORT = 18099;
const BASE = `http://localhost:${PORT}${BASIS}`;
const demo = JSON.parse(readFileSync(new URL("./ausgabe/_demo/demo.json", import.meta.url), "utf8"));
const person = (name) => demo.personen.find((p) => p.name === name);

let server, b, ctx, p, cdp;
const anfragen = [];
const fehler = [];

before(async () => {
  server = await starte(PORT, (pfad) => anfragen.push(pfad));
  const pfad = process.env.OPENEXCLUSA_E2E_CHROME ?? ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find(existsSync);
  b = await chromium.launch({ executablePath: pfad, args: ["--no-sandbox", "--no-proxy-server"] });
  ctx = await b.newContext({ locale: "de-DE", viewport: { width: 1300, height: 900 } });
  p = await ctx.newPage();
  p.on("pageerror", (e) => fehler.push(String(e)));
  cdp = await ctx.newCDPSession(p);
  await cdp.send("ServiceWorker.enable");
});
after(async () => {
  await b?.close();
  server?.close();
});

async function alsPerson(name) {
  await p.goto(BASE + "/");
  await p.waitForSelector("#oc-demo", { timeout: 90000 });
  const zug = p.locator("#oc-demo button", { hasText: "Zugänge" });
  if ((await zug.getAttribute("aria-expanded")) !== "true") await zug.click();
  const geladen = p.waitForEvent("load", { timeout: 90000 });
  await p.locator("#oc-demo button", { hasText: "Anmelden als " + name }).click();
  await geladen;
  assert.ok(!new URL(p.url()).pathname.startsWith(BASIS + "/anmelden"), p.url());
  await p.waitForSelector("nav.leiste");
}

// api: Aufruf aus der Seite heraus, wie die Oberfläche (über den Service Worker).
function api(method, pfad, body, typ = "application/json") {
  return p.evaluate(
    async ([method, pfad, body, typ, basis]) => {
      const ich = await (await fetch(basis + "/api/v1/ich")).json();
      const init = { method, headers: { "X-CSRF-Token": ich.csrf ?? "" } };
      if (body !== null) {
        init.headers["Content-Type"] = typ;
        init.body = typ === "application/json" ? JSON.stringify(body) : Uint8Array.from(body);
      }
      const r = await fetch(basis + pfad, init);
      const text = await r.text();
      return { status: r.status, text };
    },
    [method, pfad, body ?? null, typ, BASIS],
  );
}

async function neustartServiceWorker() {
  await p.waitForTimeout(800); // die Datenbank sichert kurz nach der letzten Anfrage
  await cdp.send("ServiceWorker.stopAllWorkers");
  await p.waitForTimeout(300);
}

test("Startseite lädt die Demo, Leiste nach Corporate Design", async () => {
  await p.goto(BASE + "/");
  await p.waitForSelector("#oc-demo", { timeout: 90000 });
  assert.match(await p.locator("#oc-demo").innerText(), /Klick-Demo/);
  assert.match(await p.locator("#oc-demo").innerText(), new RegExp("OpenExclusa " + demo.version.replace(/\./g, "\\.")));
  // Ohne Anmeldung die echte Anmeldeseite von OpenExclusa.
  await p.waitForSelector('input[autocomplete="username"]', { timeout: 30000 });
  const schrift = await p.locator("#oc-demo").evaluate((e) => getComputedStyle(e).fontFamily);
  assert.match(schrift, /D-DIN/);
});

let mandant = "";
const json = (r) => JSON.parse(r.text);
const konto = async (login) => json(await api("GET", `/api/v1/ad/${mandant}/konten?q=${login}`)).konten[0];

test("Eva Fuchs stellt Anträge, sieht aber kein AD", async () => {
  await alsPerson("Eva Fuchs");
  const ich = json(await api("GET", "/api/v1/ich"));
  assert.equal(ich.email, person("Eva Fuchs").email);
  mandant = ich.mandanten[0].id;
  const r = await api("GET", `/api/v1/ad/${mandant}/konten?q=a`);
  assert.ok(r.status === 403 || r.status === 404, r.status + " " + r.text.slice(0, 200));
  const a = json(await api("GET", `/api/v1/antraege/${mandant}`));
  assert.ok(JSON.stringify(a).includes("Lena"), JSON.stringify(a).slice(0, 300));
});

test("Eva meldet einen Eintritt: Rechte wie bei aus dem Verzeichnis, Häkchen aus dem Katalog", async () => {
  await alsPerson("Eva Fuchs");
  await p.goto(BASE + "/antraege");
  await p.click("button.klein >> text=Eintritt melden");
  await p.fill("form.formular input >> nth=0", "Tim");
  await p.fill("form.formular input >> nth=1", "Tester");
  const beginn = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
  await p.fill("form.formular input[type=date] >> nth=0", beginn);
  await p.selectOption("form.formular select", { label: "Beispiel GmbH › Mitarbeitende › Vertrieb" });
  // Vorschlag beim Tippen: nur Konten unter den Einheiten, die Eva leitet.
  await p.fill("form.formular input[role=combobox]", "jon");
  await p.waitForSelector('[role=option] >> text=Jonas Wolf');
  await bild("eintritt-kollege");
  await p.click('[role=option] >> text=Jonas Wolf');
  await p.waitForSelector("text=Gewählt: Jonas Wolf (jonas.wolf)");
  // Häkchen: was Vertrieb vergibt, nichts von Technik.
  await p.waitForSelector("form.formular fieldset.haken-gruppe");
  const haken = await p.locator("form.formular fieldset.haken-gruppe label").allTextContents();
  assert.ok(haken.some((x) => x.includes("Info")) && !haken.some((x) => x.includes("Technik")), haken.join(" | "));
  await p.locator("form.formular fieldset.haken-gruppe input[type=checkbox]").first().check();
  await bild("eintritt-haeken");
  await p.click("form.formular button.knopf.voll");
  await p.waitForSelector("text=Tim Tester");
  const liste = json(await api("GET", `/api/v1/antraege/${mandant}`)).antraege;
  const tim = liste.find((a) => a.daten.nachname === "Tester");
  assert.ok(tim && tim.positionen === 1 && tim.daten.wie_konto === "jonas.wolf", JSON.stringify(tim));
  // Fremde Konten (Technik) schlägt die Suche nicht vor.
  const fremd = json(await api("GET", `/api/v1/antraege/${mandant}/kollegen?q=${encodeURIComponent("a")}a`)).kollegen;
  assert.ok(fremd.every((k) => k.einheit.includes("Vertrieb")), JSON.stringify(fremd));
});

test("Sam Service entsperrt ein Konto im Beispiel-AD", async () => {
  await alsPerson("Sam Service");
  const k = await konto("mira.specht");
  assert.equal(k.gesperrt, true, JSON.stringify(k));
  const r = await api("POST", `/api/v1/ad/${mandant}/konten/${k.id}/entsperren`, {});
  assert.equal(r.status, 200, r.text);
  assert.equal((await konto("mira.specht")).gesperrt, false);
});

test("Sam Service scheitert an geschützten Konten und Gruppen", async () => {
  const ruf = async (...a) => {
    const r = await api(...a);
    let body = r.text;
    try {
      body = JSON.parse(r.text);
    } catch {
      // kein JSON
    }
    return { status: r.status, body };
  };
  await alsPerson("Sam Service");
  const mandant = (await ruf("GET", "/api/v1/ich")).body.mandanten[0].id;
  const konto = async (login) => (await ruf("GET", `/api/v1/ad/${mandant}/konten?q=${login}`)).body.konten.find((k) => k.anmeldename === login);
  // Mitglied der Gruppe, die in OpenExclusa Admins macht (nie angemeldet),
  // Dienstkonto mit SPN, Konto der Schutzliste: geschützt, nichts geht.
  for (const [login, grund] of [["tom.dachs", "Rechten in OpenExclusa"], ["svc-zeiterfassung", "servicePrincipalName"], ["werkstatt-pc", "Schutzliste"]]) {
    const k = await konto(login);
    assert.ok(k, login + " fehlt");
    const d = (await ruf("GET", `/api/v1/ad/${mandant}/konten/${k.id}`)).body;
    assert.equal(d.darf_aendern, false, login);
    assert.equal(d.konto.geschuetzt, true, login);
    assert.match(d.konto.schutzgrund, new RegExp(grund), login);
    for (const [aktion, body] of [["kennwort", { kennwort: "Uebernahme-2026!x" }], ["entsperren", {}], ["deaktivieren", {}]]) {
      const r = await ruf("POST", `/api/v1/ad/${mandant}/konten/${k.id}/${aktion}`, body);
      assert.equal(r.status, 403, `${login} ${aktion}: ${JSON.stringify(r.body)}`);
    }
  }
  // Die Gruppe selbst: nicht in der Auswahl, nicht vergebbar, auch nicht beim Anlegen.
  const gruppen = (await ruf("GET", `/api/v1/ad/${mandant}/gruppen`)).body.gruppen;
  assert.ok(!gruppen.some((g) => g.name === "OpenExclusa-Admins"), "Rollengruppe in der Auswahl");
  await alsPerson("Alex Admin");
  const rolle = (await ruf("GET", `/api/v1/ad/${mandant}/schutz/suche?q=OpenExclusa-Admins`)).body.objekte[0];
  const liste = (await ruf("GET", `/api/v1/ad/${mandant}/schutz`)).body;
  assert.ok(liste.eintraege.some((e) => e.art === "konto" && /Terminal/.test(e.name)), JSON.stringify(liste.eintraege));
  assert.ok(liste.merkmale.find((m) => m.schluessel === "spn").treffer >= 1);
  assert.ok(liste.merkmale.find((m) => m.schluessel === "rollengruppen").treffer >= 1);
  await alsPerson("Sam Service");
  const mira = await konto("mira.specht");
  let r = await ruf("POST", `/api/v1/ad/${mandant}/konten/${mira.id}/gruppen`, { gruppe_id: rolle.id, aktion: "hinzu" });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.match(r.body.fehler, /Rechte in OpenExclusa/);
  const ous = (await ruf("GET", `/api/v1/ad/${mandant}/ous`)).body.ous;
  r = await ruf("POST", `/api/v1/ad/${mandant}/konten`, {
    ou_id: ous.find((o) => o.name === "Vertrieb").id, vorname: "Rita", nachname: "Rolle", anmeldename: "rita.rolle", upn_suffix: "beispiel.example", aktiv: true, gruppen: [rolle.id],
  });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(await konto("rita.rolle"), undefined, "Konto trotz Ablehnung angelegt");
  // UPN-Endung und Mail-Domäne, die das Verzeichnis bzw. die Anbindung nicht kennt.
  for (const extra of [{ upn_suffix: "fremd.example" }, { upn_suffix: "beispiel.example", mail: "rita@fremd.example" }]) {
    r = await ruf("POST", `/api/v1/ad/${mandant}/konten`, { ou_id: ous.find((o) => o.name === "Vertrieb").id, vorname: "Rita", nachname: "Rolle", anmeldename: "rita.rolle", aktiv: true, ...extra });
    assert.equal(r.status, 400, JSON.stringify(r.body));
  }
  assert.equal(await konto("rita.rolle"), undefined);
  // In der Oberfläche: das Konto zeigt den Schutz mit Zeichen und Wort.
  await p.goto(BASE + "/konten/" + (await konto("tom.dachs")).id);
  await p.waitForSelector("text=Rechten in OpenExclusa", { timeout: 20000 });
});

test("Nach Neustart des Service Workers: angemeldet, Konto bleibt entsperrt", async () => {
  await neustartServiceWorker();
  await p.reload();
  await p.waitForSelector("nav.leiste", { timeout: 60000 });
  const ich = json(await api("GET", "/api/v1/ich"));
  assert.equal(ich.email, person("Sam Service").email);
  assert.equal((await konto("mira.specht")).gesperrt, false);
});

test("Robin Prüfer bestätigt den Austritt, den Sam beantragt hat", async () => {
  await alsPerson("Robin Prüfer");
  const liste = json(await api("GET", `/api/v1/ad/${mandant}/bestaetigungen`));
  const offen = (liste.bestaetigungen ?? liste).find((x) => x.status === "offen");
  assert.ok(offen, JSON.stringify(liste).slice(0, 300));
  const r = await api("POST", `/api/v1/ad/${mandant}/bestaetigungen/${offen.id}/ausfuehren`, {});
  assert.equal(r.status, 200, r.text);
  const k = json(await api("GET", `/api/v1/ad/${mandant}/konten/${(await konto("paul.reh")).id}`));
  assert.ok((k.konto ?? k).laeuft_ab ?? (k.konto ?? k).ablauf, JSON.stringify(k).slice(0, 300));
});

// Eintrittsmeldung, ganzer Weg in der Oberfläche: HR erfasst,
// Leitung reicht ein, IT fragt zurück, Leitung antwortet, IT nimmt mit einer
// Streichung an, Konto angelegt, Protokoll zeigt Mitteilung und Annahme.
const bilder = process.env.OPENEXCLUSA_DEMO_BILDER;
const bild = async (name) => bilder && p.screenshot({ path: `${bilder}/${name}.png`, fullPage: true });

test("Eintrittsmeldung: Pia erfasst, Eva reicht ein, Sam nimmt an und legt das Konto an", async () => {
  await alsPerson("Pia Personal");
  // HR landet direkt bei den Mitteilungen und sieht kein AD.
  await p.waitForSelector("text=Eintrittsmeldungen");
  assert.ok([403, 404].includes((await api("GET", `/api/v1/ad/${mandant}/konten?q=a`)).status));
  await bild("mitteilungen-hr");
  await p.fill('form.formular input >> nth=0', "Nora");
  await p.fill('form.formular input >> nth=1', "Neumann");
  const beginn = new Date(Date.now() + 25 * 86400000).toISOString().slice(0, 10);
  await p.fill('form.formular input[type=date] >> nth=0', beginn);
  await p.fill('form.formular input >> nth=4', "Innendienst");
  await p.fill('form.formular input >> nth=5', "40999");
  await p.selectOption("form.formular select", { label: "Beispiel GmbH › Mitarbeitende › Vertrieb" });
  await p.click("form.formular button.knopf.voll");
  await p.waitForSelector("text=der Leitung zugewiesen");
  const ms = json(await api("GET", `/api/v1/mitteilungen/${mandant}`)).mitteilungen;
  const nora = ms.find((m) => m.daten.nachname === "Neumann");
  assert.equal(nora.vorgang, "bei_leitung", JSON.stringify(nora));
  // Die mögliche Dublette aus dem Bau der Demo sieht HR als „zu klären“.
  assert.ok(ms.some((m) => m.status === "zu_klaeren"), JSON.stringify(ms).slice(0, 200));

  await alsPerson("Eva Fuchs");
  await p.click("text=Berechtigungen wählen >> nth=0");
  await p.waitForSelector("text=Von HR gemeldet");
  // Eva kann mehrere Vorgänge haben: den von Nora öffnen.
  const evaListe = json(await api("GET", `/api/v1/antraege/${mandant}?status=bei_leitung`)).antraege;
  const antrag = evaListe.find((a) => a.daten.nachname === "Neumann");
  assert.ok(antrag && antrag.handeln, JSON.stringify(evaListe).slice(0, 300));
  await p.goto(BASE + "/antraege/" + antrag.id);
  await p.waitForSelector("text=Von HR gemeldet");
  assert.ok(!(await p.content()).includes("40999"), "Personalnummer im Formular der Leitung");
  await bild("vorgang-leitung");
  await p.check("label:has-text('Zugang von unterwegs (VPN)') input");
  await p.check("label:has-text('Info') input");
  await p.click("text=Sonderwunsch hinzufügen");
  await p.fill(".sonderwunsch input >> nth=0", "Laufwerk Technik (T:) lesen");
  await p.fill(".sonderwunsch input >> nth=1", "Stimmt Angebote mit der Technik ab");
  await p.click("text=Weiter zur Zusammenfassung");
  await p.waitForSelector(".zusammenfassung");
  await bild("vorgang-leitung-zusammenfassung");
  await p.click("button:has-text('Einreichen')");
  await p.waitForSelector("text=Eingereicht. Die IT ist informiert.");

  await alsPerson("Sam Service");
  await p.goto(BASE + "/antraege/" + antrag.id);
  await p.waitForSelector("text=Prüfen und annehmen");
  await p.click("button:has-text('Rückfrage') >> nth=0");
  await p.fill(".it-bearbeitung textarea", "Wofür genau das Laufwerk der Technik?");
  await p.click("text=Rückfrage senden");
  await p.waitForSelector("text=Rückfrage gesendet.");

  await alsPerson("Eva Fuchs");
  await p.goto(BASE + "/antraege/" + antrag.id);
  await p.waitForSelector("text=Rückfrage der IT");
  await p.fill("textarea[required]", "Für die gemeinsamen Angebote mit der Technik, nur lesen.");
  await p.click("text=Weiter zur Zusammenfassung");
  await p.click("button:has-text('Einreichen')");
  await p.waitForSelector("text=Eingereicht. Die IT ist informiert.");

  await alsPerson("Sam Service");
  await p.goto(BASE + "/antraege/" + antrag.id);
  await p.waitForSelector("text=Über die Vorlage hinaus");
  await bild("vorgang-it");
  const pos = json(await api("GET", `/api/v1/antraege/${mandant}/${antrag.id}/verlauf`)).positionen;
  assert.equal(pos.length, 3, JSON.stringify(pos));
  for (const x of pos) {
    const zeile = p.locator(".positionen li", { hasText: x.name || x.text });
    if (x.herkunft === "sonderwunsch") {
      await zeile.locator("label:has-text('gestrichen') input").check();
      await zeile.locator("input:not([type=radio])").fill("Lesezugriff gibt die Technik selbst frei");
    } else {
      await zeile.locator("label:has-text('angenommen') input").check();
    }
  }
  await p.click("button:has-text('Annehmen')");
  await p.waitForSelector("text=Angenommen. Jetzt das Konto anlegen.");
  await p.click("button:has-text('Konto anlegen')");
  await p.waitForSelector("text=Vorbelegt aus Antrag");
  // Vorlage und angenommene Positionen kommen nach dem Abgleich ins Formular.
  await p.waitForSelector(".abgleich", { timeout: 30000 });
  await p.waitForFunction(() => document.querySelectorAll("form.formular input[type=checkbox]:checked").length >= 3, null, { timeout: 30000 });
  await bild("eintritt-aus-antrag");
  await p.click("form.formular button.knopf.voll");
  await p.waitForSelector("text=angelegt", { timeout: 30000 });
  const fertig = json(await api("GET", `/api/v1/antraege/${mandant}/${antrag.id}`)).antrag;
  assert.equal(fertig.status, "erledigt", JSON.stringify(fertig));
  const k = await konto("nora.neumann");
  assert.ok(k, "Konto fehlt");
  const liste = json(await api("GET", `/api/v1/ad/${mandant}/protokolle?konto=${k.id}`));
  const erstes = (liste.protokolle ?? [])[0];
  assert.ok(erstes, JSON.stringify(liste).slice(0, 300));
  const text = JSON.stringify(json(await api("GET", `/api/v1/ad/${mandant}/protokolle/${erstes.id}`)));
  assert.ok(text.includes("mitteilung") && text.includes("angenommen_von") && text.includes("gestrichen"), text.slice(0, 600));
  // Vorlage plus angenommene Positionen, ohne den gestrichenen Sonderwunsch.
  assert.ok(text.includes("VPN") && text.includes("Postfach info") && !text.includes("CN=Laufwerk Technik"), text.slice(0, 1500));
});

// Import: Pia lädt eine Datei hoch, sieht die Vorschau je Zeile und
// importiert; die Einheit kommt über die Kennung. Sam gibt die Mitteilung
// ohne Leitung an eine Person weiter.
test("Import aus einer Datei und Weiterleiten an eine Person", async () => {
  await alsPerson("Pia Personal");
  await p.waitForSelector("text=Eintrittsmeldungen");
  const tagDE = (n) => new Date(Date.now() + n * 86400000).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" });
  const datei =
    "Vorname;Name;Eintrittsdatum;Pers.-Nr.;Stelle;Kostenstelle\r\n" +
    `Ida;Import;${tagDE(40)};40200;Innendienst;40\r\n` +
    `Kai;Keller;${tagDE(41)};40201;Lager;Unbekannt 77\r\n` +
    "Max;Muster;01.03.27;;;40\r\n";
  await p.locator(".kopfzeile button[aria-pressed]").nth(1).click();
  await p.setInputFiles(".import input[type=file]", { name: "eintritte.csv", mimeType: "text/csv", buffer: Buffer.from(datei) });
  await p.waitForSelector(".import-tabelle");
  await p.waitForSelector("text=Fehler: Datum bitte als TT.MM.JJJJ");
  await p.waitForSelector("text=Einheit unbekannt");
  await bild("import-vorschau");
  await p.click(".import button.knopf.voll");
  await p.waitForSelector("text=Import abgeschlossen");
  await bild("import-ergebnis");
  const ms = json(await api("GET", `/api/v1/mitteilungen/${mandant}`)).mitteilungen.filter((m) => m.quelle === "import");
  assert.equal(ms.length, 2, JSON.stringify(ms).slice(0, 300));
  const ida = ms.find((m) => m.daten.nachname === "Import");
  assert.equal(ida.status, "zugeordnet");
  assert.ok(ida.einheit_dn.includes("Vertrieb"), ida.einheit_dn);
  assert.equal(ms.find((m) => m.daten.nachname === "Keller").status, "zu_klaeren");
  // HR darf weder Personen suchen noch weiterleiten.
  assert.equal((await api("GET", `/api/v1/antraege/${mandant}/personen?q=robin`)).status, 404);

  await alsPerson("Sam Service");
  const offen = json(await api("GET", `/api/v1/mitteilungen/${mandant}?status=zu_klaeren`)).mitteilungen;
  const timo = offen.find((m) => m.daten.nachname === "Tal");
  assert.equal(timo?.klaerung, "keine_leitung", JSON.stringify(offen).slice(0, 300));
  await p.goto(BASE + "/mitteilungen/" + timo.id);
  const karte = p.locator("#m-" + timo.id);
  await karte.locator("button", { hasText: "An eine Person weiterleiten" }).click();
  await karte.locator(".person-suche input").fill("robin");
  await karte.locator(".person-suche button.knopf").click();
  await karte.locator(".person-suche .treffer button").first().click();
  await karte.locator("label.feld input").last().fill("Technik hat keine Leitung");
  await bild("an-person");
  await karte.locator("button.knopf.voll").click();
  await p.waitForFunction((id) => !document.querySelector("#m-" + CSS.escape(id) + " .person-suche"), timo.id);
  const danach = json(await api("GET", `/api/v1/mitteilungen/${mandant}/${timo.id}`)).mitteilung;
  assert.equal(danach.status, "zugeordnet", JSON.stringify(danach));
  assert.equal(danach.vorgang, "bei_leitung");
});

test("Emil Empfang (eigene Rolle) setzt ein Kennwort, mehr nicht", async () => {
  await alsPerson("Emil Empfang");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  const status = JSON.parse((await api("GET", `/api/v1/ad/${mandant}`)).text);
  assert.equal(status.rolle, "leser");
  assert.deepEqual(status.aktionen, ["entsperren", "kennwort"]);
  const k = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=mira.specht`)).text).konten.find((x) => x.anmeldename === "mira.specht");
  let r = await api("POST", `/api/v1/ad/${mandant}/konten/${k.id}/kennwort`, { kennwort: "Empfang-setzt-2026!x", wechseln: true });
  assert.equal(r.status, 200, r.text);
  for (const [pfad, body] of [["deaktivieren", {}], ["austritt", { grund: "Probe" }], ["gruppen", { gruppe_id: k.id, aktion: "hinzu" }]]) {
    r = await api("POST", `/api/v1/ad/${mandant}/konten/${k.id}/${pfad}`, body);
    assert.ok(r.status === 403 || r.status === 404, `${pfad}: ${r.status} ${r.text}`);
  }
  // Geschützte Konten bleiben auch für die eigene Rolle tabu.
  const tom = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=tom.dachs`)).text).konten.find((x) => x.anmeldename === "tom.dachs");
  r = await api("POST", `/api/v1/ad/${mandant}/konten/${tom.id}/kennwort`, { kennwort: "Empfang-setzt-2026!x" });
  assert.equal(r.status, 403, r.text);
  for (const pfad of ["rollen", "berechtigte-gruppen"]) assert.equal((await api("GET", `/api/v1/ad/${mandant}/${pfad}`)).status, 404, pfad);
  // In der Oberfläche: nur die erlaubten Knöpfe.
  await p.goto(BASE + "/konten/" + k.id);
  await p.waitForSelector("button:has-text('Kennwort setzen')", { timeout: 20000 });
  assert.equal(await p.locator("button", { hasText: /^Deaktivieren$/ }).count(), 0);
  assert.equal(await p.locator("button", { hasText: /^Austritt$/ }).count(), 0);
});

test("Alex Admin sieht die eigene Rolle und die Gruppe mit Rolle; OpenExclusa befüllt sie nicht", async () => {
  await alsPerson("Alex Admin");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  const rollen = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/rollen`)).text).rollen;
  assert.equal(rollen[0].name, "Empfang");
  assert.ok(rollen[0].personen.some((x) => x.name === "Emil Empfang" && x.quelle === "hand"));
  const zu = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/berechtigte-gruppen`)).text).gruppen;
  assert.ok(zu.some((g) => /^CN=OE-Empfang,/.test(g.gruppe_dn) && g.eigene_rolle === "Empfang"), JSON.stringify(zu));
  const gruppe = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/schutz/suche?q=OE-Empfang`)).text).objekte.find((o) => o.art === "gruppe");
  const k = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=mira.specht`)).text).konten.find((x) => x.anmeldename === "mira.specht");
  const r = await api("POST", `/api/v1/ad/${mandant}/konten/${k.id}/gruppen`, { gruppe_id: gruppe.id, aktion: "hinzu" });
  assert.equal(r.status, 403, r.text);
  await p.goto(BASE + "/verwaltung/ad");
  await p.waitForSelector("#rollen h3:has-text('Empfang')", { timeout: 20000 });
  await p.waitForSelector("#berechtigte-gruppen td:has-text('OE-Empfang')");
});

test("Sam Service: Wer hat Zugriff auf eine Gruppe, und warum hat Mira sie?", async () => {
  await alsPerson("Sam Service");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  const liste = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen/uebersicht`)).text).gruppen;
  const vertrieb = liste.find((g) => g.name === "Laufwerk Vertrieb");
  assert.ok(vertrieb && vertrieb.mitglieder > 0 && vertrieb.verwendet.includes("vorlage"), JSON.stringify(vertrieb));
  assert.ok(liste.some((g) => g.name === "OE-Empfang" && g.mit_rolle), "Gruppe mit Rolle fehlt");
  const m = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen/${vertrieb.id}/mitglieder`)).text);
  const mira = m.mitglieder.find((x) => x.anmeldename === "mira.specht");
  assert.ok(mira && mira.ueber.length === 0, JSON.stringify(m.mitglieder));
  const wege = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten/${mira.id}/gruppen-wege`)).text).gruppen;
  assert.ok(wege.some((g) => g.name === "Laufwerk Vertrieb" && g.ueber.length === 0), JSON.stringify(wege));
  await p.goto(BASE + "/gruppen/" + vertrieb.id);
  await p.waitForSelector("text=Wer hat Zugriff?", { timeout: 20000 });
  await p.waitForSelector(".mitglieder-liste >> text=Mira Specht");
});

test("Sam Service befristet eine Gruppe; der Vorgang steht am Konto", async () => {
  await alsPerson("Sam Service");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  const konto = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=mira.specht`)).text).konten.find((x) => x.anmeldename === "mira.specht");
  const gruppe = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen`)).text).gruppen.find((g) => g.name === "VPN");
  const bis = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
  const r = await api("POST", `/api/v1/ad/${mandant}/konten/${konto.id}/gruppen`, { gruppe_id: gruppe.id, aktion: "hinzu", bis, grund: "Messe" });
  assert.equal(r.status, 200, r.text);
  const v = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/vorgaenge?konto=${konto.id}`)).text).vorgaenge.find((x) => x.art === "gruppe_weg");
  assert.ok(v && v.status === "geplant" && v.daten.bis === bis, JSON.stringify(v));
  await p.goto(BASE + "/konten/" + konto.id);
  await p.waitForSelector("text=Befristete Gruppe", { timeout: 20000 });
});

test("Eva Fuchs stimmt als Besitzerin einer Aufnahme zu", async () => {
  await alsPerson("Eva Fuchs");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  await p.goto(BASE + "/antraege");
  await p.waitForSelector("#besitz >> text=Zur Zustimmung als Besitzer", { timeout: 20000 });
  const liste = JSON.parse((await api("GET", `/api/v1/besitz/${mandant}/anfragen`)).text).anfragen;
  const a = liste.find((x) => x.sicht === "besitzer" && x.anmeldename === "lea.amsel" && x.status === "offen");
  assert.ok(a, JSON.stringify(liste));
  const r = await api("POST", `/api/v1/besitz/${mandant}/anfragen/${a.id}/zustimmen`, { text: "passt" });
  assert.equal(r.status, 200, r.text);
  await alsPerson("Sam Service");
  const k = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=lea.amsel`)).text).konten.find((x) => x.anmeldename === "lea.amsel");
  const d = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten/${k.id}`)).text);
  assert.ok(d.konto.gruppen.some((g) => g.startsWith("CN=CRM Benutzer,")), JSON.stringify(d.konto.gruppen));
});

test("Eva Fuchs entscheidet in der Rezertifizierung, Sam führt aus", async () => {
  await alsPerson("Eva Fuchs");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  await p.goto(BASE + "/antraege");
  await p.waitForSelector("#rezert >> text=Berechtigungen bestätigen: Quartal 4", { timeout: 20000 });
  const d = JSON.parse((await api("GET", `/api/v1/rezert/${mandant}`)).text);
  const x = d.posten.find((y) => y.gruppe_dn.startsWith("CN=Drucker Erdgeschoss,") && !y.entscheidung);
  assert.ok(x, JSON.stringify(d.posten.slice(0, 3)));
  await p.locator(`#rezert button[aria-label="„Drucker Erdgeschoss“ für ${x.konto_name} entfernen"]`).click();
  await p.waitForSelector("#rezert >> text=Zum Entfernen vorgemerkt.", { timeout: 20000 });
  await alsPerson("Sam Service");
  await p.goto(BASE + "/");
  await p.waitForSelector("#rezert-heute >> text=Quartal 4", { timeout: 20000 });
  const runde = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/rezert`)).text).runden[0];
  const r = await api("POST", `/api/v1/ad/${mandant}/rezert/${runde.id}/ausfuehren`);
  assert.equal(r.status, 200, r.text);
  assert.equal(JSON.parse(r.text).ergebnis.entfernt, 1, r.text);
  const k = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten/${x.konto_id}`)).text);
  assert.ok(!k.konto.gruppen.some((g) => g.startsWith("CN=Drucker Erdgeschoss,")), JSON.stringify(k.konto.gruppen));
});

test("Sam Service nimmt Mira nach Evas Berechtigungsantrag in VPN auf", async () => {
  await alsPerson("Sam Service");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  await p.goto(BASE + "/");
  await p.waitForSelector("#rechte-heute >> text=Zugang von unterwegs (VPN)", { timeout: 20000 });
  const a = JSON.parse((await api("GET", `/api/v1/rechte/${mandant}`)).text).antraege.find((x) => x.anmeldename === "mira.specht" && x.status === "offen");
  assert.ok(a);
  const r = await api("POST", `/api/v1/rechte/${mandant}/${a.id}/entscheiden`, { ja: true, text: "" });
  assert.equal(r.status, 200, r.text);
  assert.equal(JSON.parse(r.text).status, "erledigt", r.text);
  const k = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=mira.specht`)).text).konten.find((x) => x.anmeldename === "mira.specht");
  const d = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten/${k.id}`)).text);
  assert.ok(d.konto.gruppen.some((g) => g.startsWith("CN=VPN,")), JSON.stringify(d.konto.gruppen));
});

test("Sam Service nimmt Paul Reh in den Verteiler Vertrieb auf", async () => {
  await alsPerson("Sam Service");
  const mandant = JSON.parse((await api("GET", "/api/v1/ich")).text).mandanten[0].id;
  const gr = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen/uebersicht`)).text).gruppen.find((g) => g.name === "Verteiler Vertrieb");
  assert.equal(gr.art, "verteiler");
  assert.equal(gr.mail, "vertrieb@beispiel.example");
  await p.goto(BASE + "/gruppen/" + gr.id);
  await p.waitForSelector(".gruppe-aufnehmen", { timeout: 20000 });
  await p.fill(".gruppe-aufnehmen form input", "paul.reh");
  await p.click(".gruppe-aufnehmen form button");
  await p.locator(".gruppe-aufnehmen button", { hasText: "Aufnehmen" }).click();
  await p.waitForSelector(".mitglieder-liste >> text=Paul Reh", { timeout: 20000 });
});

test("Zurücksetzen: frischer Stand", async () => {
  p.once("dialog", (d) => d.accept());
  await p.locator("#oc-demo button", { hasText: "Zurücksetzen" }).click();
  await p.waitForSelector('input[autocomplete="username"]', { timeout: 90000 });
  await alsPerson("Sam Service");
  assert.equal((await konto("mira.specht")).gesperrt, true);
});

test("Leiste und Startseite auf Englisch, wenn der Browser es will", async () => {
  const c2 = await b.newContext({ locale: "en-US" });
  const p2 = await c2.newPage();
  await p2.goto(BASE + "/_demo/start.html");
  assert.equal(await p2.locator("h1").textContent(), "Click demo");
  await p2.waitForSelector("#oc-demo", { timeout: 90000 });
  assert.match(await p2.locator("#oc-demo").innerText(), /Click demo[\s\S]*Accounts to try/);
  await c2.close();
});

test("Nur Dateien der Demo vom Webserver, keine Skriptfehler", async () => {
  console.log("Anfragen an den Webserver:", [...new Set(anfragen)].join(" "));
  const fremd = anfragen.filter((a) => !a.startsWith(BASIS + "/_demo/") && a !== BASIS + "/demo-sw.js" && a !== BASIS + "/");
  // Erlaubt: die erste Seite, bevor der Service Worker läuft (Startseite).
  assert.ok(fremd.length <= 2, "an den Webserver: " + fremd.join(", "));
  assert.deepEqual(fehler, []);
});
