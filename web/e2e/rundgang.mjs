// SPDX-License-Identifier: AGPL-3.0-only
//
// Browser-Rundgang mit dem echten Programm: meldet sich an, richtet bei Bedarf
// zweiten Faktor, Verzeichnis und Freigaben über die API ein und besucht alle
// Seiten hell und dunkel, am Desktop (1360 px) und am Handy (390 px). Geprüft
// werden: kein Skriptfehler, kein Querscrollen, keine schweren Befunde von
// axe-core (WCAG 2.2 AA). Bildschirmfotos landen in OE_AUS.
//
// Umgebung: OE_URL, OE_EMAIL, OE_PASSWORT, OE_CHROME (Pfad zu Chromium), OE_CHROME_ARGS,
// OE_AUS (Ordner), optional OE_AD (url|binddn|passwort|basis) und OE_AD_CA.

import { chromium } from "playwright-core";
import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const url = process.env.OE_URL ?? "http://localhost:8080";
const email = process.env.OE_EMAIL;
const passwort = process.env.OE_PASSWORT;
const aus = process.env.OE_AUS ?? "rundgang";
mkdirSync(aus, { recursive: true });
const axe = readFileSync(new URL("../node_modules/axe-core/axe.min.js", import.meta.url), "utf8");

function totp(geheim, versatz = 0) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of geheim.replace(/=+$/, "")) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const zaehler = Buffer.alloc(8);
  zaehler.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + versatz));
  const h = createHmac("sha1", key).update(zaehler).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, "0");
}

// OE_CHROME_ARGS: weitere Schalter, z. B. --ignore-certificate-errors für eine
// Probeinstallation mit eigener Wurzel (Docker).
const zusatz = (process.env.OE_CHROME_ARGS ?? "").split(" ").filter(Boolean);
const browser = await chromium.launch({ executablePath: process.env.OE_CHROME, args: ["--no-sandbox", ...zusatz] });
const fehler = [];
const ctx = await browser.newContext({ viewport: { width: 1360, height: 900 }, locale: "de-DE" });
const page = await ctx.newPage();
page.on("pageerror", (e) => fehler.push("Skriptfehler: " + e.message));
page.on("console", (m) => m.type() === "error" && !/Failed to load resource/.test(m.text()) && fehler.push("Konsole: " + m.text()));
page.on("response", (r) => r.status() >= 400 && r.status() !== 404 && r.status() !== 409 && fehler.push(`HTTP ${r.status()}: ${r.request().method()} ${new URL(r.url()).pathname}`));

async function api(method, pfad, body) {
  return page.evaluate(
    async ([method, pfad, body]) => {
      const ich = await (await fetch("/api/v1/ich")).json();
      const r = await fetch(pfad, {
        method,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": ich.csrf },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await r.text();
      return { status: r.status, text };
    },
    [method, pfad, body],
  );
}

// Anmelden.
await page.goto(url + "/anmelden");
await page.screenshot({ path: `${aus}/anmelden-hell-desktop.png` });
await page.locator("form input").first().fill(email);
await page.fill("input[type=password]", passwort);
await page.click("button.knopf.voll");
if (process.env.OE_TOTP) {
  await page.locator("input[autocomplete=one-time-code]").fill(totp(process.env.OE_TOTP));
  await page.click("button.knopf.voll");
}
await page.waitForTimeout(1500);
fehler.length = 0; // 401 von /api/v1/ich vor der Anmeldung

// Zweiter Faktor (für Betreiber-Einstellungen und Verzeichnisse mit Code).
let geheim = process.env.OE_TOTP ?? "";
const ich0 = JSON.parse((await api("GET", "/api/v1/ich")).text);
if (!ich0.zwei_faktor_aktiv) {
  const e = JSON.parse((await api("POST", "/api/v1/zwei-faktor/einrichten", {})).text);
  if (!e.geheimnis) throw new Error("2FA einrichten: " + JSON.stringify(e));
  geheim = e.geheimnis;
  const r = await api("POST", "/api/v1/zwei-faktor/bestaetigen", { code: totp(geheim) });
  if (r.status !== 200) throw new Error("2FA: " + r.text);
  writeFileSync(`${aus}/totp.txt`, geheim);
  await page.goto(url + "/");
}
const ich = JSON.parse((await api("GET", "/api/v1/ich")).text);
const mandant = ich.mandanten[0].id;

// Verzeichnis und Freigaben, wenn angegeben und noch nicht da.
if (process.env.OE_AD) {
  const [adUrl, bind, pw, basis] = process.env.OE_AD.split("|");
  const st = JSON.parse((await api("GET", `/api/v1/ad/${mandant}`)).text);
  if (!st.anbindung) {
    let r = await api("POST", "/api/v1/verzeichnisse", {
      mandant, name: "Test-AD", url: adUrl, ca: process.env.OE_AD_CA, bind_dn: bind, passwort: pw, base_dn: basis, domaenen: [basis.replace(/DC=/gi, "").replace(/,/g, ".").toLowerCase()], code: totp(geheim, 1),
    });
    if (r.status !== 201 && r.status !== 200) throw new Error("Verzeichnis: " + r.status + " " + r.text);
    const id = JSON.parse(r.text).id;
    r = await api("PUT", `/api/v1/ad/${mandant}/anbindung`, { verzeichnis_id: id });
    if (r.status !== 200) throw new Error("Anbindung: " + r.text);
    const ous = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/ous`)).text).ous;
    for (const [prefix, modus] of [["OU=Test,", "schreiben"], ["OU=Zweite,", "schreiben"], ["OU=Mitarbeitende,", "lesen"], ["OU=Gruppen,", "schreiben"]]) {
      const ou = ous.find((o) => o.dn.startsWith(prefix));
      if (ou) await api("POST", `/api/v1/ad/${mandant}/freigaben`, { ou_id: ou.id, modus });
    }
    // Beispiel-Struktur: Vorlage mit Stichtag, Leitung, ein Antrag.
    const gruppen = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen`)).text).gruppen;
    const g = (n) => gruppen.find((x) => x.name === n)?.id;
    const ou = (p) => ous.find((o) => o.dn.startsWith(p))?.id;
    await api("PUT", `/api/v1/ad/${mandant}/vorlagen`, { ou_id: ou("OU=Test,"), gruppen: [g("Laufwerk Projekte")], abteilung: "Bau", wechseln: true, aktiv: true });
    await api("PUT", `/api/v1/ad/${mandant}/vorlagen`, {
      ou_id: ou("OU=Abteilung A,"), gueltig_ab: "2027-01-01", gruppen: [g("Laufwerk Archiv")], gruppen_ohne: [g("Laufwerk Projekte")], titel: "Sachbearbeitung", wechseln: true, aktiv: true,
    });
    await api("POST", `/api/v1/ad/${mandant}/leitungen`, { ou_id: ou("OU=Abteilung A,"), person_id: ich.id, gueltig_ab: "2026-01-01" });
    await api("POST", `/api/v1/ad/${mandant}/dienstleister`, { name: "Rechenzentrum", mail: "rz@dienst.example", bei_eintritt: "Postfach anlegen", aktiv: true });
    await api("POST", `/api/v1/ad/${mandant}/postfaecher`, { name: "Bau", adresse: "bau@bs.test", gruppe_id: g("Abteilung Bau") });
    // Schutzliste: eine Gruppe und ein Konto (wenn das Test-AD sie hat).
    for (const [q, grund] of [["Rolle-Admins", "Admin-Gruppe des Hauses"], ["max.dachs", "Dienstkonto der Fachverfahren"]]) {
      const o = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/schutz/suche?q=${encodeURIComponent(q)}`)).text).objekte?.[0];
      if (o) await api("POST", `/api/v1/ad/${mandant}/schutz`, { objekt_id: o.id, grund });
    }
    // Eigene Rolle, eine hier angelegte Gruppe und ihre Zuordnung zur Rolle.
    const rolle = JSON.parse((await api("POST", `/api/v1/ad/${mandant}/rollen`, {
      name: "Empfang", beschreibung: "Entsperren und Kennwort setzen für die Verwaltung", aktionen: ["entsperren", "kennwort"], ou_ids: [ou("OU=Test,")],
    })).text).id;
    await api("POST", `/api/v1/ad/${mandant}/gruppen`, { ou_id: ou("OU=Gruppen,"), name: "OE-Empfang", beschreibung: "Empfang, darf entsperren" });
    const neu = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen`)).text).gruppen.find((x) => x.name === "OE-Empfang")?.id;
    if (rolle && neu) await api("POST", `/api/v1/ad/${mandant}/berechtigte-gruppen`, { gruppe_id: neu, eigene_rolle_id: rolle });
    // Eine befristete Mitgliedschaft (Ina bis in 30 Tagen in „Laufwerk Archiv“).
    const ina = (JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=ina.kranich`)).text).konten ?? [])[0]?.id;
    const bis = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
    if (ina && g("Laufwerk Archiv")) await api("POST", `/api/v1/ad/${mandant}/konten/${ina}/gruppen`, { gruppe_id: g("Laufwerk Archiv"), aktion: "hinzu", bis });
    // Gruppe mit Besitzer: Lea Leitung (ohne Zugriff aufs Verzeichnis) besitzt
    // „Abteilung Bau“; die Aufnahme von Ina wartet auf ihre Zustimmung.
    const lea = JSON.parse((await api("POST", "/api/v1/benutzer", { mandant_id: mandant, email: "lea.leitung@example.com", anzeigename: "Lea Leitung", passwort: "probe-passwort-nur-fuer-proben-2" })).text);
    if (lea.id) await api("PUT", `/api/v1/benutzer/${lea.id}/rollen/${mandant}`, { rolle: "antrag" });
    if (lea.id && g("Abteilung Bau")) {
      await api("POST", `/api/v1/ad/${mandant}/gruppen/${g("Abteilung Bau")}/besitzer`, { person_id: lea.id });
      if (ina) await api("POST", `/api/v1/ad/${mandant}/konten/${ina}/gruppen`, { gruppe_id: g("Abteilung Bau"), aktion: "hinzu", grund: "Vertretung Bauamt" });
    }
    // Import: eine Kennung und eine Mitteilung für eine Einheit ohne Leitung.
    await api("POST", `/api/v1/mitteilungen/${mandant}/kennungen`, { kennung: "40", einheit_id: ou("OU=Abteilung A,") });
    await api("POST", `/api/v1/mitteilungen/${mandant}`, { daten: { vorname: "Ole", nachname: "Ohne", beginn: "2027-03-01" }, einheit_id: ou("OU=Zweite,") });
    const konten = JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=eva.fuchs`)).text).konten ?? [];
    if (konten[0]) await api("POST", `/api/v1/ad/${mandant}/konten/${konten[0].id}/wechsel`, { ou_id: ou("OU=Zweite,"), datum: "2027-04-01", gruppen_abgleichen: true });
    await api("POST", `/api/v1/antraege/${mandant}`, { art: "eintritt", daten: { vorname: "Lea", nachname: "Lang", beginn: "2027-02-01",
      ou_id: ou("OU=Abteilung A,"), titel: "Leitung Bau", gruppen: "Laufwerk Projekte", wie_konto: "eva.fuchs" } });
  }
}

const kontoEva = process.env.OE_AD ? (JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=eva.fuchs`)).text).konten ?? [])[0]?.id : "";
// Eine verschachtelte Gruppe für „Wer hat Zugriff?“ und ein Konto darin für „Warum?“.
const gruppeProbe = process.env.OE_AD
  ? (JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen/uebersicht`)).text).gruppen ?? []).find((g) => g.name === "Zugriff-Probe")?.id
  : "";
const gruppeBau = process.env.OE_AD
  ? (JSON.parse((await api("GET", `/api/v1/ad/${mandant}/gruppen/uebersicht`)).text).gruppen ?? []).find((g) => g.name === "Abteilung Bau")?.id
  : "";
const kontoIna = process.env.OE_AD ? (JSON.parse((await api("GET", `/api/v1/ad/${mandant}/konten?q=ina.kranich`)).text).konten ?? [])[0]?.id : "";
// Ein Vorgang aus einer Eintrittsmeldung, wenn es einen gibt (Klick-Demo).
const vorgang = (JSON.parse((await api("GET", `/api/v1/antraege/${mandant}`)).text).antraege ?? []).find((a) => a.mitteilung_id)?.id;
const seiten = (
  (process.env.OE_SEITEN ??
    "/,/konten," + (kontoEva ? "/konten/" + kontoEva + "," : "") + "/gruppen," + (gruppeProbe ? "/gruppen/" + gruppeProbe + "," : "") + (gruppeBau ? "/gruppen/" + gruppeBau + "," : "") + (kontoIna ? "/konten/" + kontoIna + "#wege," : "") + "/eintritt,/organisation,/mitteilungen,/mitteilungen#import,/mitteilungen#maske,/mitteilungen#person,/antraege,/protokolle,/verwaltung/ad,/verwaltung/ad#rollen,/verwaltung/mail,/verwaltung/erscheinungsbild,/verwaltung/installation,/ueber") +
  (vorgang ? ",/antraege/" + vorgang : "")
)
  .split(",")
  .filter(Boolean);
const befunde = [];
// Beispieldatei für die Vorschau des Imports: über Kennung, unbekannte
// Einheit, Dublette in der Datei, zwei Fehler.
const importDatei =
  "Vorname;Name;Eintrittsdatum;Pers.-Nr.;Stelle;Kostenstelle\r\nIda;Import;01.03.2027;P-100;Sachbearbeitung;40\r\nKai;Keller;02.03.2027;;;Unbekannt 77\r\n" +
  "ida;IMPORT;05.03.2027;;;40\r\nMax;Muster;01.03.27;;;40\r\nLea;http://boese.example;01.03.2027;;;40\r\n";
for (const breite of [1360, 390]) {
  await page.setViewportSize({ width: breite, height: breite > 500 ? 900 : 844 });
  for (const thema of ["hell", "dunkel"]) {
    await ctx.addCookies([{ name: "openexclusa-thema", value: thema, url }]);
    for (const s of seiten) {
      await page.goto(url + s.split("#")[0]);
      await page.waitForLoadState("networkidle");
      await page.waitForTimeout(250);
      // Zustände einer Seite, die erst nach einem Klick sichtbar sind.
      const zustand = s.split("#")[1];
      if (zustand === "import") {
        await page.locator(".kopfzeile button[aria-pressed]").nth(1).click();
        await page.setInputFiles(".import input[type=file]", { name: "eintritte.csv", mimeType: "text/csv", buffer: Buffer.from(importDatei) });
        await page.waitForSelector(".import-tabelle", { timeout: 10000 }).catch(() => befunde.push(`${s}: keine Vorschau`));
      } else if (zustand === "maske") {
        await page.locator(".kopfzeile button[aria-pressed]").first().click();
        await page.locator("details.einfuegen > summary").click();
        await page.fill("details.einfuegen textarea", "Vorname: Lena\nNachname: Lustig\nEintritt: 01.03.2027\nGehalt: geheim");
        await page.locator("details.einfuegen button").click();
      } else if (zustand === "person") {
        const knopf = page.locator(".mitteilung .reihe button", { hasText: /Person/ }).first();
        if (await knopf.count()) {
          await knopf.click();
          await page.fill(".person-suche input", "admin");
          await page.locator(".person-suche button.knopf").click();
          await page.waitForTimeout(400);
        }
      } else if (zustand === "wege") {
        await page.locator("details.gruppen-wege > summary").click();
        await page.waitForSelector("details.gruppen-wege .mitglieder-liste", { timeout: 10000 }).catch(() => befunde.push(`${s}: keine Wege`));
      } else if (zustand === "rollen") {
        await page.locator("#rollen > button.knopf").click();
        await page.fill("#rollen form input", "Personalbüro");
        await page.locator("#rollen form input[type=checkbox]").first().check();
      }
      const name = `${s.replace(/[\/#]/g, "_") || "_start"}-${thema}-${breite}`;
      await page.screenshot({ path: `${aus}/${name}.png`, fullPage: true });
      if (zustand === "rollen") {
        for (const teil of ["rollen", "gruppe-anlegen", "berechtigte-gruppen"]) {
          const el = page.locator("#" + teil);
          if (await el.count()) await el.screenshot({ path: `${aus}/${name}-${teil}.png` });
          else befunde.push(`${name}: Abschnitt ${teil} fehlt`);
        }
      }
      const quer = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      if (quer > 1) befunde.push(`${name}: Querscrollen ${quer} px`);
      await page.evaluate(axe);
      const v = await page.evaluate(async () => {
        const r = await window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"] });
        return r.violations.filter((x) => x.impact === "serious" || x.impact === "critical").map((x) => `${x.id} (${x.nodes.length}): ${x.nodes[0]?.target}`);
      });
      for (const x of v) befunde.push(`${name}: ${x}`);
    }
  }
}
await browser.close();
const alles = [...fehler, ...befunde];
writeFileSync(`${aus}/befunde.txt`, alles.join("\n") + "\n");
console.log(alles.length ? alles.join("\n") : "Rundgang ohne Befund");
process.exit(alles.length ? 1 : 0);
