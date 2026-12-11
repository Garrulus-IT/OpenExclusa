// SPDX-License-Identifier: AGPL-3.0-only

// „Text einfügen“: Zeilen „Feld: Wert“ füllen die Maske vor.

import { test } from "node:test";
import assert from "node:assert/strict";
import { tag, zerlege } from "../src/einfuegen.ts";

test("deutsche Mail mit üblichen Feldnamen", () => {
  const r = zerlege(
    "Hallo IT,\r\n\r\nVorname: Lena\r\nName: Lustig-Groß\r\nEintrittsdatum: 01.03.2027\r\nBefristet bis = 28.2.2028\r\nPers.-Nr.: P-4711\r\n" +
      "Stelle: Sachbearbeitung (Bau)\r\nKostenstelle: 40\r\nBemerkung: kommt aus Bonn: mit Laptop\r\n\r\nViele Grüße",
  );
  assert.deepEqual(r.daten, {
    vorname: "Lena",
    nachname: "Lustig-Groß",
    beginn: "2027-03-01",
    befristet_bis: "2028-02-28",
    personalnummer: "P-4711",
    titel: "Sachbearbeitung (Bau)",
    einheit_text: "40",
    hinweis: "kommt aus Bonn: mit Laptop",
  });
  assert.deepEqual(r.uebergangen, ["Hallo IT,", "Viele Grüße"]);
  assert.equal(r.erkannt.length, 8);
});

test("englische Feldnamen, Groß und Klein egal", () => {
  const r = zerlege("FIRST NAME: Ada\nlast name: Lovelace\nStart date: 2027-04-01\nDepartment: Engineering");
  assert.deepEqual(r.daten, { vorname: "Ada", nachname: "Lovelace", beginn: "2027-04-01", einheit_text: "Engineering" });
});

test("unbekanntes, leeres und doppeltes wird übergangen", () => {
  const r = zerlege("Vorname: Ada\nVorname: Eva\nKennwort: geheim\nNachname:\nBeginn: 01.03.27\nohne Trenner");
  assert.deepEqual(r.daten, { vorname: "Ada" });
  assert.equal(r.uebergangen.length, 5);
});

test("Werte bleiben Text und werden auf die Länge des Felds gekürzt", () => {
  const r = zerlege("Vorname: =cmd|'/C calc'!A0\nHinweis: " + "ä".repeat(600) + "\nNachname: <b>x</b>");
  assert.equal(r.daten.vorname, "=cmd|'/C calc'!A0");
  assert.equal(Array.from(r.daten.hinweis ?? "").length, 500);
  assert.equal(r.daten.nachname, "<b>x</b>");
});

test("Datum nur in drei Formen", () => {
  assert.equal(tag("1.3.2027"), "2027-03-01");
  assert.equal(tag("31.12.2027"), "2027-12-31");
  assert.equal(tag("2027-03-01"), "2027-03-01");
  for (const s of ["01.03.27", "46082", "03/01/2027", "1. März 2027", ""]) assert.equal(tag(s), null);
});

test("sehr langer Text: höchstens 200 Zeilen, höchstens 20 Übergangene gemerkt", () => {
  const r = zerlege("x\n".repeat(5000) + "Vorname: Ada");
  assert.equal(r.uebergangen.length, 20);
  assert.deepEqual(r.daten, {});
});
