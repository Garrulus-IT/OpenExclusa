// SPDX-License-Identifier: AGPL-3.0-only

// Was die Seite des Erscheinungsbilds (aus dem Modul
// github.com/garrulus-it/erscheinungsbild, web/) von OpenExclusa braucht.

import type { ZstForm } from "./Zustand";

export { api, ApiError } from "./api";
export { adresse } from "./basis";
export { datum, useT, useTexte } from "./texte";
export { useMeldung } from "./Verwaltung";
export { Zst } from "./Zustand";

export const PRODUKT = "OpenExclusa";

/** OpenExclusa verschickt Mails (Name und Knopffarbe einstellbar). */
export const MAILS = true;

/** Vorschau: zwei Einträge der Leiste und drei Zustände der Kontenliste. */
export const VORSCHAU: { nav: readonly string[]; zustaende: readonly (readonly [ZstForm, string])[] } = {
  nav: ["rahmen.uebersicht", "rahmen.konten"],
  zustaende: [
    ["ok", "ad.z_aktiv"],
    ["krit", "ad.z_gesperrt"],
    ["warn", "ad.z_kennwort_aendern"],
  ],
};
