// SPDX-License-Identifier: AGPL-3.0-only

// Einrichtung im Browser gegen einen eigenen Server mit HTTPS durch
// OpenExclusa (lauf.sh startet ihn mit eigener Datenbank). Der Link gilt nur
// bis „Fertig“: Ansichten und Prüfungen der Schritte laufen in eigenen
// Fenstern mit demselben Link, abgeschlossen wird zuletzt.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { browser, kontrast, zuBreit } from "./hilfe.mjs";

const BASE = process.env.OPENEXCLUSA_E2E_EINRICHTUNG ?? "";
const TOKEN = process.env.OPENEXCLUSA_E2E_EINRICHTUNG_TOKEN ?? "";
const bilder = process.env.OPENEXCLUSA_E2E_BILDER;
const aus = !BASE || !TOKEN;
const PASSWORT = "einrichtung-e2e-passwort";

let b;
const fehler = [];
before(async () => {
  if (aus) return;
  // Das vorläufige Zertifikat ist selbstsigniert; der Test vergleicht den
  // Fingerabdruck nicht (das prüft der Go-Test), der Browser soll nur laden.
  b = await browser(["--ignore-certificate-errors"]);
  if (bilder) mkdirSync(bilder, { recursive: true });
});
after(async () => {
  await b?.close();
});

const ueberlauf = (s) => s.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);

async function fenster(breite, thema, sprache = "de-DE") {
  const c = await b.newContext({ locale: sprache, viewport: { width: breite, height: breite < 500 ? 844 : 900 }, ignoreHTTPSErrors: true });
  await c.addCookies([{ name: "openexclusa-thema", value: thema, url: BASE }]);
  const s = await c.newPage();
  s.on("pageerror", (e) => fehler.push(String(e)));
  return { c, s };
}

// bis: 1 Konto, 2 Adresse und HTTPS (Zertifikat erzeugt), 3 Prüfen.
async function bisSchritt(s, bis) {
  await s.goto(BASE + "/einrichtung#" + TOKEN);
  await s.locator("h2.einr-h2").waitFor();
  assert.ok(!s.url().includes("#"), "Token bleibt in der Adresszeile");
  if (bis === 1) return;
  await s.getByLabel("Hauptmandant").fill("Beispiel GmbH");
  await s.getByLabel("Name des ersten Admins").fill("Alex Admin");
  await s.getByLabel("E-Mail-Adresse").fill("admin@example.com");
  // Das erste Passwortfeld trägt seinen Hinweis im Namen; deshalb über die Reihenfolge.
  await s.locator('input[autocomplete="new-password"]').nth(0).fill(PASSWORT);
  await s.getByLabel("Passwort wiederholen").fill(PASSWORT);
  await s.click("button.knopf.voll");
  await s.locator("h2.einr-h2", { hasText: "Adresse und HTTPS" }).waitFor();
  await s.locator("textarea").first().fill("127.0.0.1\nkonten.example.com");
  await s.click("button:has-text('Zertifikat erzeugen')");
  await s.locator("strong", { hasText: "Zertifikat bereit" }).waitFor();
  if (bis === 2) return;
  await s.click("button.knopf.voll:has-text('Weiter')");
  await s.locator("h2.einr-h2", { hasText: "Prüfen und fertig" }).waitFor();
}

async function pruefeAnsicht(s, name, breite, thema) {
  await s.waitForTimeout(200);
  assert.equal(await ueberlauf(s), false, `${name} läuft bei ${breite} px ${thema} über: ${await zuBreit(s)}`);
  const k = await kontrast(s);
  assert.deepEqual(k, [], `${name} ${breite} px ${thema}`);
  if (bilder) await s.screenshot({ path: join(bilder, `einrichtung-${name}-${breite}-${thema}.png`), fullPage: true });
}

for (const breite of [1280, 390]) {
  for (const thema of ["hell", "dunkel"]) {
    test(`Einrichtung ${breite} px ${thema}: kein Überlauf, Kontrast`, { skip: aus }, async () => {
      for (const [nr, name] of [
        [1, "konto"],
        [2, "https"],
        [3, "pruefen"],
      ]) {
        const { c, s } = await fenster(breite, thema);
        await bisSchritt(s, nr);
        await pruefeAnsicht(s, name, breite, thema);
        await c.close();
      }
    });
  }
}

test("Einrichtung: Barrierefreiheit mit axe", { skip: aus }, async () => {
  const axe = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
  const befunde = [];
  for (const nr of [1, 2, 3]) {
    const { c, s } = await fenster(1280, "hell");
    await bisSchritt(s, nr);
    if (nr === 2) await s.check("input[name=art] >> nth=1"); // Felder für das eigene Zertifikat
    await s.evaluate(axe);
    const r = await s.evaluate(() => axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] }));
    for (const v of r.violations) befunde.push(`Schritt ${nr}: ${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
    await c.close();
  }
  assert.deepEqual(befunde, []);
});

test("Einrichtung auf Englisch", { skip: aus }, async () => {
  const { c, s } = await fenster(390, "dunkel", "en-GB");
  await s.goto(BASE + "/einrichtung#" + TOKEN);
  await s.locator("h1", { hasText: "Set up OpenExclusa" }).waitFor();
  await s.getByLabel("Main tenant").fill("Example Ltd");
  // Fehler vom Server auf Englisch (Zertifikat mit Platzhalter)
  await s.getByLabel("Name of the first admin").fill("Alex Admin");
  await s.getByLabel("Email address").fill("admin@example.com");
  await s.locator('input[autocomplete="new-password"]').nth(0).fill(PASSWORT);
  await s.getByLabel("Repeat password").fill(PASSWORT);
  await s.click("button.knopf.voll");
  await s.locator("textarea").first().fill("*.example.com");
  await s.click("button:has-text('Create certificate')");
  await s.locator("p.meldung.fehler", { hasText: "Not a valid host name" }).waitFor();
  await pruefeAnsicht(s, "en-https-fehler", 390, "dunkel");
  // Umschalten auf Deutsch
  await s.click("button:has-text('Deutsch')");
  await s.locator("h1", { hasText: "OpenExclusa einrichten" }).waitFor();
  await c.close();
});

test("Einrichtung abschließen, danach läuft OpenExclusa", { skip: aus }, async () => {
  const { c, s } = await fenster(1280, "hell");
  await bisSchritt(s, 3);
  await s.click("button:has-text('Einrichtung abschließen')");
  await s.locator("h2.einr-h2", { hasText: "Eingerichtet" }).waitFor();
  await s.locator("button", { hasText: "Wurzel herunterladen" }).waitFor();
  const link = await s.locator("a.knopf.voll").getAttribute("href");
  assert.equal(link, "https://127.0.0.1/anmelden");
  await pruefeAnsicht(s, "fertig", 1280, "hell");
  await s.setViewportSize({ width: 390, height: 844 });
  await s.evaluate(() => document.documentElement.setAttribute("data-thema", "dunkel"));
  await pruefeAnsicht(s, "fertig", 390, "dunkel");
  const [download] = await Promise.all([s.waitForEvent("download"), s.click("button:has-text('Wurzel herunterladen')")]);
  assert.equal(download.suggestedFilename(), "openexclusa-wurzel.crt");
  await c.close();
  // Der Server wechselt auf den eigentlichen Betrieb: Anmeldung statt Einrichtung,
  // die Wurzel gibt es öffentlich, der alte Link ist verbraucht.
  const n = await fenster(1280, "hell");
  for (let i = 0; i < 40; i++) {
    const r = await n.s.goto(BASE + "/anmelden").catch(() => null);
    if (r && (await n.s.locator('input[autocomplete="username"]').count())) break;
    await n.s.waitForTimeout(250);
  }
  await n.s.locator('input[autocomplete="username"]').waitFor();
  const w = await n.s.request.get(BASE + "/openexclusa-wurzel.crt");
  assert.equal(w.status(), 200);
  assert.match(await w.text(), /BEGIN CERTIFICATE/);
  await n.s.goto(BASE + "/einrichtung#" + TOKEN);
  await n.s.locator("h2.einr-h2", { hasText: "Schon eingerichtet" }).waitFor();
  await n.c.close();
});

test("Einrichtung: keine Fehler im Browser", { skip: aus }, () => {
  assert.deepEqual(fehler, []);
});
