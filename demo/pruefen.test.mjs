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

test("Sam Service entsperrt ein Konto im Beispiel-AD", async () => {
  await alsPerson("Sam Service");
  const k = await konto("mira.specht");
  assert.equal(k.gesperrt, true, JSON.stringify(k));
  const r = await api("POST", `/api/v1/ad/${mandant}/konten/${k.id}/entsperren`, {});
  assert.equal(r.status, 200, r.text);
  assert.equal((await konto("mira.specht")).gesperrt, false);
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
