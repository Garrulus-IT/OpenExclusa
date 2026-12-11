// SPDX-License-Identifier: AGPL-3.0-only

// „Text einfügen“: Zeilen „Feld: Wert“ (etwa aus einer Mail) werden zu den
// Feldern der Maske. Reine Funktion ohne Netz: Der Browser füllt nur vor,
// gespeichert wird erst mit dem Knopf der Maske.

export type MaskenFeld = "vorname" | "nachname" | "beginn" | "befristet_bis" | "titel" | "personalnummer" | "einheit_text" | "hinweis";

// Übliche Feldnamen, klein und ohne Leer- und Sonderzeichen, deutsch und englisch.
const NAMEN: Record<string, MaskenFeld> = {
  vorname: "vorname",
  vornamen: "vorname",
  rufname: "vorname",
  firstname: "vorname",
  givenname: "vorname",
  forename: "vorname",
  nachname: "nachname",
  name: "nachname",
  familienname: "nachname",
  zuname: "nachname",
  lastname: "nachname",
  surname: "nachname",
  familyname: "nachname",
  beginn: "beginn",
  eintritt: "beginn",
  eintrittsdatum: "beginn",
  ersterarbeitstag: "beginn",
  arbeitsbeginn: "beginn",
  startdatum: "beginn",
  start: "beginn",
  startdate: "beginn",
  firstday: "beginn",
  firstworkingday: "beginn",
  entrydate: "beginn",
  befristetbis: "befristet_bis",
  befristung: "befristet_bis",
  befristet: "befristet_bis",
  vertragsende: "befristet_bis",
  enddatum: "befristet_bis",
  enddate: "befristet_bis",
  limiteduntil: "befristet_bis",
  stellenbezeichnung: "titel",
  stelle: "titel",
  funktion: "titel",
  titel: "titel",
  position: "titel",
  tätigkeit: "titel",
  taetigkeit: "titel",
  jobtitle: "titel",
  title: "titel",
  personalnummer: "personalnummer",
  personalnr: "personalnummer",
  persnr: "personalnummer",
  pnr: "personalnummer",
  employeeid: "personalnummer",
  employeenumber: "personalnummer",
  staffnumber: "personalnummer",
  einheit: "einheit_text",
  organisationseinheit: "einheit_text",
  abteilung: "einheit_text",
  bereich: "einheit_text",
  kostenstelle: "einheit_text",
  amt: "einheit_text",
  team: "einheit_text",
  unit: "einheit_text",
  department: "einheit_text",
  costcenter: "einheit_text",
  hinweis: "hinweis",
  hinweise: "hinweis",
  bemerkung: "hinweis",
  bemerkungen: "hinweis",
  anmerkung: "hinweis",
  notiz: "hinweis",
  note: "hinweis",
  notes: "hinweis",
  remark: "hinweis",
  comment: "hinweis",
};

const GRENZE: Record<MaskenFeld, number> = {
  vorname: 64,
  nachname: 64,
  beginn: 10,
  befristet_bis: 10,
  titel: 128,
  personalnummer: 32,
  einheit_text: 200,
  hinweis: 500,
};

function schluessel(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9äöüß]/g, "");
}

// tag bringt TT.MM.JJJJ, T.M.JJJJ oder JJJJ-MM-TT in die Form des Datumsfelds.
export function tag(s: string): string | null {
  const iso = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (iso) return s;
  const de = /^(\d{1,2})\.(\d{1,2})\.(\d{4})$/.exec(s);
  if (!de) return null;
  return `${de[3]}-${(de[2] ?? "").padStart(2, "0")}-${(de[1] ?? "").padStart(2, "0")}`;
}

export interface Zerlegt {
  daten: Partial<Record<MaskenFeld, string>>;
  erkannt: MaskenFeld[];
  uebergangen: string[];
}

// zerlege liest höchstens 200 Zeilen. Eine Zeile zählt, wenn vor dem ersten
// Doppelpunkt oder Gleichheitszeichen ein bekannter Feldname steht; das erste
// Vorkommen eines Felds gewinnt. Alles andere steht in „uebergangen“.
export function zerlege(text: string): Zerlegt {
  const out: Zerlegt = { daten: {}, erkannt: [], uebergangen: [] };
  for (const roh of text.split(/\r?\n/).slice(0, 200)) {
    const zeile = roh.trim();
    if (!zeile) continue;
    const i = zeile.search(/[:=]/);
    const feld = i > 0 ? NAMEN[schluessel(zeile.slice(0, i))] : undefined;
    let wert = i > 0 ? zeile.slice(i + 1).trim() : "";
    if (!feld || !wert || out.daten[feld] !== undefined) {
      if (out.uebergangen.length < 20) out.uebergangen.push(zeile.slice(0, 80));
      continue;
    }
    if (feld === "beginn" || feld === "befristet_bis") {
      const t = tag(wert);
      if (!t) {
        if (out.uebergangen.length < 20) out.uebergangen.push(zeile.slice(0, 80));
        continue;
      }
      wert = t;
    }
    out.daten[feld] = Array.from(wert).slice(0, GRENZE[feld]).join("");
    out.erkannt.push(feld);
  }
  return out;
}
