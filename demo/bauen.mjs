// SPDX-License-Identifier: AGPL-3.0-only

// Baut die Klick-Demo nach demo/ausgabe/.
//
// Der Ablauf benutzt nur das echte Programm:
//   1. PostgreSQL als PGlite (dieselbe Datenbank, die später im Browser
//      läuft), erreichbar über einen lokalen Socket.
//   2. Das Programm (für diesen Rechner gebaut) migriert und richtet ein;
//      openexclusa-demo legt das Beispiel-AD (internal/demoad) an und startet
//      den Server der Demo mit diesem Verzeichnis.
//   3. Über die HTTP-API (wie die Oberfläche) entstehen die Personen der Demo
//      (mit zweitem Faktor), die Anbindung ans Beispiel-AD, Freigaben,
//      Vorlagen, Anträge und geplante Vorgänge.
//   4. Der Stand der Datenbank wird gespeichert; dazu kommen der Server als
//      WebAssembly, PGlite und der Service Worker.
//
// Aufruf aus demo/: npm ci && node bauen.mjs
// Braucht Go (wie für das Programm) und Node.

import { PGlite } from "@electric-sql/pglite";
import { PGLiteSocketServer } from "@electric-sql/pglite-socket";
import { build } from "esbuild";
import { execFileSync, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync, mkdtempSync, chmodSync } from "node:fs";
import { createServer } from "node:net";
import { gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const hier = dirname(fileURLToPath(import.meta.url));
const repo = resolve(hier, "..");
const aus = join(hier, "ausgabe");
const tmp = mkdtempSync(join(tmpdir(), "openexclusa-demo-"));
const version = readFileSync(join(repo, "VERSION"), "utf8").trim();
const commit = (() => {
  try {
    return execFileSync("git", ["-C", repo, "rev-parse", "--short=12", "HEAD"], { encoding: "utf8" }).trim();
  } catch {
    return "unbekannt";
  }
})();
const ldflags = `-s -w -X github.com/garrulus-it/openexclusa/internal/version.Version=${version} -X github.com/garrulus-it/openexclusa/internal/version.Commit=${commit}`;
// Kennwort des Dienstkontos im Beispiel-AD (erfunden, wie alles hier).
const DIENST_KENNWORT = "Demo-Dienstkonto-2026!";

// Demo-Zugänge: alles erfunden, nur für die Demo. Das Passwort steht in der
// Demo selbst, es schützt nichts.
export const PASSWORT = "demo-passwort-2026";
const ROLLE_SERVER = "demo_server";

function log(...a) {
  console.log("•", ...a);
}

async function freierPort() {
  return new Promise((ok) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => ok(p));
    });
  });
}

export function totp(secret, t = Date.now()) {
  const alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret.replace(/=+$/, "").replace(/\s/g, "").toUpperCase()) bits += alph.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const ctr = Buffer.alloc(8);
  ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = createHmac("sha1", key).update(ctr).digest();
  const o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, "0");
}

// ---------------------------------------------------------------- HTTP-Client

class Sitzung {
  constructor(basis) {
    this.basis = basis;
    this.kekse = new Map();
    this.csrf = "";
  }
  async rufe(method, pfad, body) {
    const headers = { Origin: this.basis };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && this.csrf) headers["X-CSRF-Token"] = this.csrf;
    if (this.kekse.size) headers.Cookie = [...this.kekse].map(([k, v]) => `${k}=${v}`).join("; ");
    const res = await fetch(this.basis + pfad, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
    for (const c of res.headers.getSetCookie()) {
      const [kv] = c.split(";");
      const i = kv.indexOf("=");
      const name = kv.slice(0, i);
      const wert = kv.slice(i + 1);
      if (/max-age=0|expires=thu, 01 jan 1970/i.test(c) || wert === "") this.kekse.delete(name);
      else this.kekse.set(name, wert);
    }
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { text };
    }
    if (!res.ok) throw new Error(`${method} ${pfad}: ${res.status} ${text.slice(0, 200)}`);
    return data;
  }
  async anmelden(email, geheimnis) {
    const r = await this.rufe("POST", "/api/v1/sitzung", { email, passwort: PASSWORT });
    let fertig = r;
    if (r.zweiter_faktor) {
      fertig = await this.rufe("POST", "/api/v1/sitzung/zweiter-faktor", { code: totp(geheimnis) });
    }
    this.csrf = fertig.csrf;
    if (fertig.zwei_faktor_einrichten) {
      const e = await this.rufe("POST", "/api/v1/zwei-faktor/einrichten", {});
      geheimnis = e.geheimnis.replace(/\s/g, "");
      await this.rufe("POST", "/api/v1/zwei-faktor/bestaetigen", { code: totp(geheimnis) });
    }
    const ich = await this.rufe("GET", "/api/v1/ich");
    if (ich.csrf) this.csrf = ich.csrf;
    return geheimnis;
  }
}

// ---------------------------------------------------------------- Datenbank

async function datenbank() {
  const db = await PGlite.create();
  const port = await freierPort();
  const sock = new PGLiteSocketServer({ db, port, host: "127.0.0.1", maxConnections: 8 });
  await sock.start();
  await db.exec(`
    CREATE SCHEMA demo;
    CREATE TABLE demo.verzeichnis (id int PRIMARY KEY, stand bytea NOT NULL, zert text NOT NULL, schluessel text NOT NULL);
    CREATE ROLE openexclusa_app NOLOGIN;
    CREATE ROLE openexclusa_dienst NOLOGIN;
    CREATE ROLE demo_owner NOLOGIN;
    CREATE ROLE ${ROLLE_SERVER} NOLOGIN IN ROLE openexclusa_app, openexclusa_dienst;
    GRANT CREATE ON DATABASE postgres TO demo_owner;
    GRANT demo_owner, ${ROLLE_SERVER} TO postgres;
    GRANT USAGE ON SCHEMA demo TO ${ROLLE_SERVER};
    GRANT SELECT, UPDATE ON demo.verzeichnis TO ${ROLLE_SERVER};
  `);
  return { db, sock, dsn: `host=127.0.0.1 port=${port} user=postgres dbname=postgres sslmode=disable` };
}

// Asynchron: PGlite läuft in diesem Prozess und muss weiter antworten können.
function programm(args, env, eingabe, name = "openexclusa") {
  return new Promise((ok, fehler) => {
    const p = spawn(join(tmp, name), args, { env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "inherit"] });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.stdin.end(eingabe ?? "");
    p.on("exit", (code) => (code === 0 ? ok(out) : fehler(new Error(`${name} ${args[0]}: Exit ${code}`))));
  });
}

async function warte(url) {
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(url)).ok) return;
    } catch {
      // läuft noch nicht
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("Server startet nicht");
}

// ---------------------------------------------------------------- Personen

// Die Personen der Demo (alles erfunden). Sie melden sich mit Passwort und
// zweitem Faktor an; die Rollen stehen im Mandanten „Beispiel GmbH“.
const PERSONEN = [
  { email: "alex.admin@beispiel.example", name: "Alex Admin", rolle: "Admin und Betreiber: Anbindung, Freigaben, Einstellungen", role: "admin and operator: directory, releases, settings", recht: "admin" },
  { email: "sam.service@beispiel.example", name: "Sam Service", rolle: "First Level (Verwalter): Konten anlegen, entsperren, Austritte", role: "first level (manager): create accounts, unlock, exits", recht: "verwalter" },
  { email: "robin.pruefer@beispiel.example", name: "Robin Prüfer", rolle: "Verwalter, bestätigt Austritte (Vier-Augen)", role: "manager, confirms exits (four eyes)", recht: "verwalter" },
  { email: "eva.fuchs@beispiel.example", name: "Eva Fuchs", rolle: "Leitung Vertrieb: stellt Anträge", role: "head of sales: files requests", recht: "antrag" },
  { email: "pia.personal@beispiel.example", name: "Pia Personal", rolle: "HR: meldet Einstellungen", role: "HR: reports new employees", recht: "personal" },
  { email: "emil.empfang@beispiel.example", name: "Emil Empfang", rolle: "Empfang (eigene Rolle): nur entsperren und Kennwort setzen", role: "front desk (custom role): unlock and set passwords only", recht: "leser" },
];

function tag(n) {
  const d = new Date(Date.now() + n * 86400000);
  return d.toISOString().slice(0, 10);
}


async function personen(basis, ad) {
  const admin = new Sitzung(basis);
  const geheimnisse = {};
  geheimnisse[PERSONEN[0].email] = await admin.anmelden(PERSONEN[0].email);
  const ich = await admin.rufe("GET", "/api/v1/ich");
  const mandant = ich.mandanten[0].id;
  const ids = { [PERSONEN[0].email]: ich.id };
  for (const p of PERSONEN.slice(1)) {
    const u = await admin.rufe("POST", "/api/v1/benutzer", { mandant_id: mandant, email: p.email, anzeigename: p.name, passwort: PASSWORT });
    ids[p.email] = u.id;
    await admin.rufe("PUT", `/api/v1/benutzer/${u.id}/rollen/${mandant}`, { rolle: p.recht });
  }

  log("Beispiel-AD anbinden");
  // Ein frischer Code (der nächste Zeitschritt): Jeder Code gilt nur einmal.
  const v = await admin.rufe("POST", "/api/v1/verzeichnisse", {
    mandant, name: "Beispiel-AD", url: ad.url, ca: ad.ca, bind_dn: ad.dienstkonto, passwort: DIENST_KENNWORT, base_dn: ad.basis,
    domaenen: [ad.suffix], code: totp(geheimnisse[PERSONEN[0].email], Date.now() + 30000),
    // Wer im Beispiel-AD in dieser Gruppe ist, wäre in OpenExclusa Admin:
    // Die Gruppe und ihre Mitglieder sind deshalb für alle geschützt.
    gruppen: [{ gruppe: ad.rollengruppe, mandant, rolle: "admin" }],
  });
  await admin.rufe("PUT", `/api/v1/ad/${mandant}/anbindung`, { verzeichnis_id: v.id });
  const ous = (await admin.rufe("GET", `/api/v1/ad/${mandant}/ous`)).ous;
  const ou = (dn) => {
    const o = ous.find((x) => x.dn.toLowerCase() === dn.toLowerCase());
    if (!o) throw new Error("OU fehlt: " + dn);
    return o.id;
  };
  await admin.rufe("POST", `/api/v1/ad/${mandant}/freigaben`, { ou_id: ou(ad.ous.mitarbeitende), modus: "schreiben" });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/freigaben`, { ou_id: ou(ad.ous.gruppen), modus: "schreiben" });
  const gruppen = (await admin.rufe("GET", `/api/v1/ad/${mandant}/gruppen`)).gruppen;
  const g = (n) => {
    const x = gruppen.find((y) => y.name === n);
    if (!x) throw new Error("Gruppe fehlt: " + n);
    return x.id;
  };

  // Schutzliste: das Sammelkonto am Terminal der Werkstatt.
  const terminal = (await admin.rufe("GET", `/api/v1/ad/${mandant}/schutz/suche?q=werkstatt-pc`)).objekte.find((o) => o.art === "konto");
  await admin.rufe("POST", `/api/v1/ad/${mandant}/schutz`, { objekt_id: terminal.id, grund: "Sammelkonto am Terminal: Kennwort nur vor Ort durch die Technik" });

  // Eigene Rolle für den Empfang, von Hand an Emil; dazu eine hier angelegte
  // Gruppe, deren Mitglieder dieselbe Rolle bei der Anmeldung bekommen.
  const empfang = await admin.rufe("POST", `/api/v1/ad/${mandant}/rollen`, {
    name: "Empfang", beschreibung: "Entsperren und Kennwort setzen, sonst nur ansehen", aktionen: ["entsperren", "kennwort"], ou_ids: [],
  });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/rollen/${empfang.id}/personen`, { person_id: ids["emil.empfang@beispiel.example"] });
  const neueGruppe = await admin.rufe("POST", `/api/v1/ad/${mandant}/gruppen`, { ou_id: ou(ad.ous.gruppen), name: "OE-Empfang", beschreibung: "Empfang: darf in OpenExclusa entsperren" });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/berechtigte-gruppen`, { gruppe_id: neueGruppe.id, eigene_rolle_id: empfang.id });

  log("Vorlagen, Leitung, Namensregel, Sicherheit, Dienstleister, Postfächer");
  const alle = g("Alle Mitarbeitenden");
  const vorlagen = [
    { ou: ad.ous.vertrieb, gruppen: [alle, g("Laufwerk Vertrieb"), g("CRM Benutzer"), g("Drucker Erdgeschoss")], abteilung: "Vertrieb" },
    { ou: ad.ous.technik, gruppen: [alle, g("Laufwerk Technik"), g("VPN"), g("Drucker 1. OG")], abteilung: "Technik" },
    { ou: ad.ous.verwaltung, gruppen: [alle, g("Laufwerk Verwaltung"), g("Drucker 1. OG")], abteilung: "Verwaltung" },
    { ou: ad.ous.werkstatt, gruppen: [alle, g("Laufwerk Werkstatt"), g("Drucker Erdgeschoss")], abteilung: "Werkstatt" },
  ];
  for (const x of vorlagen) {
    await admin.rufe("PUT", `/api/v1/ad/${mandant}/vorlagen`, { ou_id: ou(x.ou), gruppen: x.gruppen, abteilung: x.abteilung, upn_suffix: ad.suffix, wechseln: true, aktiv: true });
  }
  // Ab dem nächsten Quartal bekommt der Vertrieb VPN statt Drucker im Erdgeschoss.
  await admin.rufe("PUT", `/api/v1/ad/${mandant}/vorlagen`, {
    ou_id: ou(ad.ous.vertrieb), gueltig_ab: tag(60), gruppen: [g("VPN")], gruppen_ohne: [g("Drucker Erdgeschoss")], wechseln: true, aktiv: true,
  });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/leitungen`, { ou_id: ou(ad.ous.vertrieb), person_id: ids["eva.fuchs@beispiel.example"], gueltig_ab: tag(-365) });
  await admin.rufe("PUT", `/api/v1/ad/${mandant}/sicherheit`, { vier_augen: ["austritt"], drossel_minute: 30, drossel_stunde: 300 });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/dienstleister`, {
    name: "Telefonanlage Muster", mail: "auftrag@telefon-muster.example", bei_eintritt: "Nebenstelle einrichten", bei_austritt: "Nebenstelle abschalten", aktiv: true,
  });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/postfaecher`, { name: "Info", adresse: "info@beispiel.example", gruppe_id: g("Postfach info") });
  await admin.rufe("POST", `/api/v1/ad/${mandant}/postfaecher`, { name: "Buchhaltung", adresse: "buchhaltung@beispiel.example", gruppe_id: g("Postfach buchhaltung") });

  log("Katalog wählbarer Berechtigungen");
  const katalog = [
    { einheit: ad.ous.vertrieb, art: "programm", name: "Kundenverwaltung (CRM)", beschreibung: "Angebote und Kontakte", gruppe: "CRM Benutzer" },
    { einheit: ad.ous.vertrieb, art: "laufwerk", name: "Laufwerk Vertrieb (V:)", beschreibung: "Ablage des Vertriebs", gruppe: "Laufwerk Vertrieb" },
    { einheit: ad.ous.vertrieb, art: "sonstiges", name: "Zugang von unterwegs (VPN)", beschreibung: "für den Außendienst", gruppe: "VPN" },
    { einheit: ad.ous.technik, art: "laufwerk", name: "Laufwerk Technik (T:)", beschreibung: "Ablage der Technik", gruppe: "Laufwerk Technik" },
    { einheit: ad.ous.technik, art: "sonstiges", name: "Zugang von unterwegs (VPN)", beschreibung: "Rufbereitschaft", gruppe: "VPN" },
  ];
  for (const k of katalog) {
    await admin.rufe("POST", `/api/v1/ad/${mandant}/katalog`, { einheit_id: ou(k.einheit), art: k.art, name: k.name, beschreibung: k.beschreibung, gruppe_id: g(k.gruppe) });
  }
  // Kennungen, wie HR die Einheiten in seinen Listen nennt (für den Import).
  await admin.rufe("POST", `/api/v1/mitteilungen/${mandant}/kennungen`, { kennung: "40", einheit_id: ou(ad.ous.vertrieb) });
  await admin.rufe("POST", `/api/v1/mitteilungen/${mandant}/kennungen`, { kennung: "T-10", einheit_id: ou(ad.ous.technik) });
  const pf = (await admin.rufe("GET", `/api/v1/ad/${mandant}/postfaecher`)).postfaecher;
  await admin.rufe("PATCH", `/api/v1/ad/${mandant}/postfaecher/${pf.find((p) => p.name === "Info").id}`, { einheit_id: ou(ad.ous.vertrieb) });

  log("Personen melden sich an, Anträge und Vorgänge");
  const sitzungen = {};
  for (const p of PERSONEN.slice(1)) {
    const s = new Sitzung(basis);
    geheimnisse[p.email] = await s.anmelden(p.email);
    sitzungen[p.email] = s;
  }
  const eva = sitzungen["eva.fuchs@beispiel.example"];
  await eva.rufe("POST", `/api/v1/antraege/${mandant}`, {
    art: "eintritt",
    daten: { vorname: "Lena", nachname: "Lang", beginn: tag(21), ou_id: ou(ad.ous.vertrieb), titel: "Innendienst", wie_konto: "mira.specht", bemerkung: "Bitte mit Zugriff auf das Postfach info@" },
  });
  const sam = sitzungen["sam.service@beispiel.example"];

  // Gruppe mit Besitzer: Eva Fuchs (Leitung Vertrieb) besitzt „CRM Benutzer“;
  // Sam möchte Lea Amsel aufnehmen, das wartet auf Evas Zustimmung.
  await admin.rufe("POST", `/api/v1/ad/${mandant}/gruppen/${g("CRM Benutzer")}/besitzer`, { person_id: ids["eva.fuchs@beispiel.example"] });
  const lea = (await sam.rufe("GET", `/api/v1/ad/${mandant}/konten?q=lea.amsel`)).konten.find((k) => k.anmeldename === "lea.amsel");
  await sam.rufe("POST", `/api/v1/ad/${mandant}/konten/${lea.id}/gruppen`, { gruppe_id: g("CRM Benutzer"), aktion: "hinzu", grund: "Unterstützt den Vertrieb im Projekt Nord" });

  // Rezertifizierung: eine laufende Runde; Eva Fuchs bestätigt die Gruppen
  // ihres Vertriebs.
  await admin.rufe("POST", `/api/v1/ad/${mandant}/rezert`, { titel: "Quartal 4", frist: tag(14) });

  // Berechtigungsantrag: Eva Fuchs beantragt für Mira Specht den Zugang von
  // unterwegs; die Gruppe hat keinen Besitzer, der Antrag liegt bei der IT.
  const mira = (await eva.rufe("GET", `/api/v1/antraege/${mandant}/kollegen?q=mira.specht`)).kollegen.find((k) => k.anmeldename === "mira.specht");
  const vpn = (await eva.rufe("GET", `/api/v1/antraege/${mandant}/angebot`)).angebot.find((e) => e.herkunft === "katalog" && e.name === "Zugang von unterwegs (VPN)");
  await eva.rufe("POST", `/api/v1/rechte/${mandant}`, { konto_id: mira.id, katalog: [vpn.id], grund: "Kundentermine im Außendienst" });

  // Eintrittsmeldungen von HR: eine mögliche Dublette (zu
  // klären), eine bei der Leitung, eine eingereicht mit Sonderwunsch, eine
  // angenommen.
  const pia = sitzungen["pia.personal@beispiel.example"];
  const melde = async (vorname, nachname, beginn, titel, extra = {}) =>
    pia.rufe("POST", `/api/v1/mitteilungen/${mandant}`, {
      daten: { vorname, nachname, beginn: tag(beginn), titel, ...extra },
      einheit_id: ou(ad.ous.vertrieb),
    });
  await melde("Lena", "Lang", 22, "Innendienst", { personalnummer: "40123" });
  await melde("Jonas", "Berg", 28, "Außendienst", { befristet_bis: tag(28 + 365), personalnummer: "40124" });
  const sofia = await melde("Sofia", "Wolf", 4, "Innendienst", { personalnummer: "40125" });
  // Die Technik hat keine Leitung eingetragen: Die IT kann an eine Person weiterleiten.
  await pia.rufe("POST", `/api/v1/mitteilungen/${mandant}`, {
    daten: { vorname: "Timo", nachname: "Tal", beginn: tag(30), titel: "Haustechnik", personalnummer: "40130" },
    einheit_id: ou(ad.ous.technik),
  });
  const tim = await melde("Tim", "Kern", 35, "Außendienst", { personalnummer: "40126" });
  const angebot = async (id) => (await eva.rufe("GET", `/api/v1/antraege/${mandant}/${id}/formular`)).angebot;
  const nimm = (liste, name) => liste.find((e) => e.name === name).id;
  const aS = await angebot(sofia.antrag_id);
  await eva.rufe("POST", `/api/v1/antraege/${mandant}/${sofia.antrag_id}/einreichen`, {
    positionen: [nimm(aS, "Info"), nimm(aS, "Zugang von unterwegs (VPN)")],
    sonderwuensche: [{ text: "Lesezugriff Laufwerk Technik (T:)", begruendung: "Stimmt Angebote mit der Technik ab" }],
    daten: { telefon: "+49 30 1234-219" },
  });
  const aT = await angebot(tim.antrag_id);
  await eva.rufe("POST", `/api/v1/antraege/${mandant}/${tim.antrag_id}/einreichen`, { positionen: [nimm(aT, "Zugang von unterwegs (VPN)")] });
  const tPos = (await sam.rufe("GET", `/api/v1/antraege/${mandant}/${tim.antrag_id}/verlauf`)).positionen;
  await sam.rufe("POST", `/api/v1/antraege/${mandant}/${tim.antrag_id}/annehmen`, {
    positionen: tPos.map((p) => ({ id: p.id, entscheidung: "angenommen" })),
    antwort: "Konto folgt zum ersten Arbeitstag.",
  });

  const konto = async (login) => (await sam.rufe("GET", `/api/v1/ad/${mandant}/konten?q=${login}`)).konten[0].id;
  // Geplanter Wechsel in einem Monat, und ein Austritt, der auf die zweite Person wartet.
  await sam.rufe("POST", `/api/v1/ad/${mandant}/konten/${await konto("ole.brandt")}/wechsel`, { ou_id: ou(ad.ous.vertrieb), datum: tag(30), gruppen_abgleichen: true });
  await sam.rufe("POST", `/api/v1/ad/${mandant}/konten/${await konto("paul.reh")}/austritt`, { datum: tag(12), gruppen_entfernen: true, grund: "Ende des Werkstudentenvertrags" });

  return PERSONEN.map((p) => ({ email: p.email, name: p.name, rolle: p.rolle, role: p.role, geheimnis: geheimnisse[p.email] ?? "" }));
}


// ---------------------------------------------------------------- Ablauf

// --nur-dateien: Datenbank und Personen vom letzten Lauf behalten, nur Server,
// Service Worker und Dateien neu (schneller beim Entwickeln).
const nurDateien = process.argv.includes("--nur-dateien");
// --basis /openexclusa/demo: Unterpfad, unter dem die Demo ausgeliefert wird
// (Voreinstellung: Wurzel). Der Server bekommt ihn als Basis-Pfad.
const basisArg = process.argv.find((a) => a.startsWith("--basis="))?.slice("--basis=".length) ?? "";
const BASIS = basisArg.replace(/\/$/, "");
if (!/^(\/[A-Za-z0-9_-]+)*$/.test(BASIS)) {
  console.error("--basis: Pfad wie /openexclusa/demo (Buchstaben, Ziffern, - und _)");
  process.exit(1);
}

async function main() {
  const d = join(aus, "_demo");
  log("Oberfläche bauen");
  execFileSync("npm", ["ci", "--no-audit", "--no-fund"], { cwd: join(repo, "web"), stdio: "inherit" });
  execFileSync("npm", ["run", "build"], { cwd: join(repo, "web"), stdio: "inherit" });

  if (!nurDateien) {
    rmSync(aus, { recursive: true, force: true });
    await datenTeil(d);
  }
  await dateienTeil(d);
}

async function datenTeil(d) {
  mkdirSync(aus, { recursive: true });

  log("Programm bauen", version, commit);
  execFileSync("go", ["build", "-trimpath", "-ldflags", ldflags, "-o", join(tmp, "openexclusa"), "./cmd/openexclusa"], { cwd: repo, stdio: "inherit" });
  execFileSync("go", ["build", "-trimpath", "-ldflags", ldflags, "-o", join(tmp, "openexclusa-demo"), "./cmd/openexclusa-demo"], { cwd: repo, stdio: "inherit" });

  log("Datenbank (PGlite) einrichten");
  const { db, sock, dsn } = await datenbank();
  const env = { OPENEXCLUSA_DB_EIGENTUEMER: dsn, OPENEXCLUSA_DB: dsn, OPENEXCLUSA_DB_DIENST: dsn };
  // Eine Sitzung für alle Verbindungen: Die Rolle gilt für alle.
  await db.exec("SET ROLE demo_owner");
  await programm(["migrieren"], env);
  await programm(["einrichten", "-mandant", "Beispiel GmbH", "-email", PERSONEN[0].email, "-name", PERSONEN[0].name], env, PASSWORT + "\n");
  await programm(["betreiber", "-email", PERSONEN[0].email], env);
  await db.exec("RESET ROLE");

  log("Beispiel-AD anlegen");
  const ad = JSON.parse(await programm(["anlegen", "-dienst-kennwort", DIENST_KENNWORT], {}, "", "openexclusa-demo"));
  await db.query("INSERT INTO demo.verzeichnis (id, stand, zert, schluessel) VALUES (1, convert_to($1, 'UTF8'), $2, $3)", [ad.stand, ad.zert, ad.schluessel]);
  await db.exec(`SET ROLE ${ROLLE_SERVER}`);

  log("Server starten und Personen anlegen");
  const schluessel = (await programm(["schluessel"], env)).trim();
  writeFileSync(join(tmp, "schluessel"), schluessel + "\n");
  chmodSync(join(tmp, "schluessel"), 0o600);
  const port = await freierPort();
  const basis = `http://localhost:${port}`;
  const srv = spawn(join(tmp, "openexclusa-demo"), ["starten", "-dsn", dsn, "-adresse", `127.0.0.1:${port}`, "-basis-url", basis, "-schluessel", join(tmp, "schluessel"), "-rolle", ROLLE_SERVER], {
    env: process.env,
    stdio: ["ignore", "inherit", "inherit"],
  });
  let personenListe;
  try {
    await warte(basis + "/api/v1/gesund");
    personenListe = await personen(basis, ad);
    // Das Verzeichnis speichert im Hintergrund; kurz Zeit lassen.
    await new Promise((r) => setTimeout(r, 500));
  } finally {
    srv.kill();
  }
  await new Promise((r) => srv.once("exit", r));

  log("Stand der Datenbank speichern");
  await sock.stop();
  await db.exec("RESET ROLE");
  // Kleiner machen: Die Vorlagen-Datenbanken braucht nur CREATE DATABASE,
  // das die Demo nie aufruft; VACUUM FULL packt die Tabellen dicht.
  await db.exec(`UPDATE pg_database SET datistemplate = false WHERE datname IN ('template0', 'template1')`);
  await db.exec("DROP DATABASE template0");
  await db.exec("DROP DATABASE template1");
  await db.exec("VACUUM FULL");
  // WAL: frische, genullte Segmente statt wiederverwendeter alter; danach
  // steht im aktuellen Segment fast nur noch der Checkpoint (16 MB → wenige kB
  // gepackt).
  await db.exec("SET wal_recycle = off");
  for (let i = 0; i < 2; i++) {
    await db.query("SELECT pg_switch_wal()");
    await db.exec("CHECKPOINT");
  }
  mkdirSync(d, { recursive: true });
  const daten = await db.dumpDataDir("none");
  mkdirSync(join(d, "pglite"), { recursive: true });
  writeFileSync(join(d, "daten.tar.gz"), gzipSync(Buffer.from(await daten.arrayBuffer()), { level: 9 }));
  await db.close();

  writeFileSync(
    join(d, "demo.json"),
    JSON.stringify({ version, commit, debug: !!process.env.DEMO_DEBUG, rolle: ROLLE_SERVER, schluessel, passwort: PASSWORT, personen: personenListe }, null, 2) + "\n",
  );
}

async function dateienTeil(d) {

  log("Server als WebAssembly bauen");
  execFileSync("go", ["build", "-trimpath", "-ldflags", ldflags, "-o", join(tmp, "openexclusa.wasm"), "./cmd/openexclusa-demo"], {
    cwd: repo,
    stdio: "inherit",
    env: { ...process.env, GOOS: "js", GOARCH: "wasm" },
  });
  writeFileSync(join(d, "openexclusa.wasm.gz"), gzipSync(readFileSync(join(tmp, "openexclusa.wasm")), { level: 9 }));
  rmSync(join(d, "openexclusa.wasm"), { force: true });
  const goroot = execFileSync("go", ["env", "GOROOT"], { encoding: "utf8" }).trim();

  log("Service Worker bündeln");
  const pgl = join(hier, "node_modules/@electric-sql/pglite/dist");
  // Große Dateien schon gepackt ausliefern (der Service Worker entpackt sie):
  // klein über die Leitung, egal wie der Webserver komprimiert.
  for (const f of ["pglite.wasm", "pglite.data"]) writeFileSync(join(d, "pglite", f + ".gz"), gzipSync(readFileSync(join(pgl, f)), { level: 9 }));
  for (const f of ["initdb.wasm"]) copyFileSync(join(pgl, f), join(d, "pglite", f));
  await build({
    entryPoints: [join(hier, "quelle/sw.js")],
    bundle: true,
    format: "iife",
    platform: "browser",
    target: "es2022",
    minify: true,
    legalComments: "linked",
    outfile: join(aus, "demo-sw.js"),
    alias: { wasm_exec: join(goroot, "lib/wasm/wasm_exec.js") },
    define: { "import.meta.url": "globalThis.__demoPglite" },
    logLevel: "warning",
    plugins: [
      {
        // PGlite lädt in Node eigene Module; im Browser nie erreicht.
        name: "ohne-node",
        setup(b) {
          b.onResolve({ filter: /^(node:)?(module|fs|fs\/promises|path|url|zlib|crypto|stream|util|os|child_process|worker_threads)$/ }, (a) => ({ path: a.path, namespace: "ohne-node" }));
          b.onLoad({ filter: /.*/, namespace: "ohne-node" }, () => ({
            contents: "export default {}; export const createRequire = () => () => { throw new Error('nur in Node'); };",
          }));
        },
      },
    ],
  });
  for (const f of ["hilfe.js", "hilfe.css", "start.js", "start.css"]) copyFileSync(join(hier, "quelle", f), join(d, f));
  // Startseite mit Basis-Pfad; auch als index.html für den Ordner selbst.
  // Was der erste Besuch lädt, gerundet auf ganze MB.
  const gross = ["demo-sw.js", "_demo/openexclusa.wasm.gz", "_demo/daten.tar.gz", "_demo/pglite/pglite.wasm.gz", "_demo/pglite/pglite.data.gz"]
    .map((f) => statSync(join(aus, f)).size)
    .reduce((a, b) => a + b, 0);
  const mb = String(Math.ceil(gross / 1e6));
  log("Erster Besuch lädt", mb, "MB");
  const start = readFileSync(join(hier, "quelle/start.html"), "utf8").replaceAll("%BASIS%", BASIS).replaceAll("%GROESSE%", mb);
  writeFileSync(join(d, "start.html"), start);
  writeFileSync(join(aus, "index.html"), start);
  const dj = JSON.parse(readFileSync(join(d, "demo.json"), "utf8"));
  dj.basis = BASIS;
  writeFileSync(join(d, "demo.json"), JSON.stringify(dj, null, 2) + "\n");
  mkdirSync(join(d, "schriften"), { recursive: true });
  for (const f of ["D-DIN.woff2", "D-DIN-Bold.woff2"]) copyFileSync(join(repo, "web/src/schriften", f), join(d, "schriften", f));
  copyFileSync(join(repo, "web/public/lizenzen/OFL-D-DIN.txt"), join(d, "schriften", "OFL-D-DIN.txt"));
  copyFileSync(join(repo, "web/public/favicon.svg"), join(d, "favicon.svg"));
  copyFileSync(join(repo, "LICENSE"), join(d, "LICENSE-OpenExclusa.txt"));
  copyFileSync(join(hier, "node_modules/@electric-sql/pglite/LICENSE"), join(d, "LICENSE-PGlite.txt"));
  copyFileSync(join(goroot, "LICENSE"), join(d, "LICENSE-Go.txt"));
  log("fertig:", aus);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
}).finally(() => rmSync(tmp, { recursive: true, force: true }));
