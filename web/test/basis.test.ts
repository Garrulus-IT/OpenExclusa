// SPDX-License-Identifier: AGPL-3.0-only

// Ziel nach der Anmeldung: nur Pfade dieser Seite.

import { test } from "node:test";
import assert from "node:assert/strict";
import { sicheresZiel } from "../src/basis.ts";

test("eigene Pfade bleiben", () => {
  assert.equal(sicheresZiel("/"), "/");
  assert.equal(sicheresZiel("/p/1/vpn?x=1#b-2"), "/p/1/vpn?x=1#b-2");
  assert.equal(sicheresZiel("/suche?q=%C3%BC"), "/suche?q=%C3%BC");
});

test("fremde Ziele werden zur Startseite", () => {
  for (const z of [
    null,
    "",
    "p/1",
    "//example.org/",
    "/\\example.org/",
    "/\t/example.org/",
    "/\n/example.org/",
    "/\r/example.org/",
    "\t//example.org/",
    "https://example.org/",
    "javascript:alert(1)",
    "/\\/example.org",
  ]) {
    assert.equal(sicheresZiel(z), "/", JSON.stringify(z));
  }
});
