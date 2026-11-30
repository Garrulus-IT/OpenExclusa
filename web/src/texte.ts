// SPDX-License-Identifier: AGPL-3.0-only

// Texte der Oberfläche. Sie kommen vom Server (internal/i18n), mit den
// Benennungen des Mandanten schon eingesetzt.
// Kein Text steht fest im Code.

import { createContext, useContext, useMemo } from "react";
import { api, type Benennung } from "./api";

export interface Texte {
  sprache: "de" | "en";
  texte: Record<string, string>;
  benennungen: Record<string, Benennung>;
}

export async function ladeTexte(sprache?: string, mandant?: string): Promise<Texte> {
  const q = new URLSearchParams();
  if (sprache) q.set("sprache", sprache);
  if (mandant) q.set("mandant", mandant);
  return api<Texte>("GET", "/api/v1/sprache?" + q.toString());
}

export const TexteKontext = createContext<Texte>({ sprache: "de", texte: {}, benennungen: {} });

export type T = (key: string, ...args: (string | number)[]) => string;

export function machT(t: Texte): T {
  return (key, ...args) => {
    const s = t.texte[key];
    if (s === undefined) return key;
    return s.replace(/\{([1-9])\}/g, (m, n: string) => {
      const v = args[Number(n) - 1];
      return v === undefined ? m : String(v);
    });
  };
}

// Dieselbe Funktion, solange sich die Texte nicht ändern: Sonst lösen
// Effekte, die von t abhängen, bei jedem Zeichnen neu aus (Endlosschleife).
export function useT(): T {
  const texte = useContext(TexteKontext);
  return useMemo(() => machT(texte), [texte]);
}

export function useTexte(): Texte {
  return useContext(TexteKontext);
}

export function datum(iso: string, sprache: string): string {
  const d = new Date(iso);
  return d.toLocaleString(sprache === "en" ? "en-GB" : "de-DE", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}
