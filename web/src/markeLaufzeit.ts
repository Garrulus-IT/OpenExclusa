// SPDX-License-Identifier: AGPL-3.0-only

// Erscheinungsbild zur Laufzeit: Der Server rechnet die Farbwerte und liefert
// sie als eigene Stildatei (marke.css); hier wird sie eingehängt und bei
// einem Wechsel des Mandanten getauscht. Dazu Name, Logo, Siegel und der
// Hinweis für die Anmeldeseite.
//
// Aus dem Modul github.com/garrulus-it/erscheinungsbild (web/), unverändert
// kopiert; ein Test im Programm prüft den Gleichstand.

import { createContext, useContext, useEffect, useState } from "react";
import { adresse, api } from "./erscheinungsbildUmgebung";

export interface MarkeInfo {
  name: string;
  siegel: boolean;
  hinweis_anmeldung: string;
  schrift: string;
  leiste: string;
  logo: { hell: boolean; dunkel: boolean; sha256?: string };
  mandant: string;
  fusszeile: string;
  dateien: { favicon?: string; anmeldebild?: string };
}

export const leereMarke: MarkeInfo = {
  name: "",
  siegel: true,
  hinweis_anmeldung: "",
  schrift: "d-din",
  leiste: "nacht",
  logo: { hell: false, dunkel: false },
  mandant: "",
  fusszeile: "",
  dateien: {},
};

/** Kennung des Stil-Links und Name des Ereignisses nach einer Änderung. */
export const MARKE_EREIGNIS = "eb-marke";

export const MarkeKontext = createContext<MarkeInfo>(leereMarke);
export const useMarke = () => useContext(MarkeKontext);

function setzeStil(mandant: string, stand: string) {
  const q = new URLSearchParams();
  if (mandant) q.set("mandant", mandant);
  q.set("v", stand);
  const href = adresse("/api/v1/marke.css?" + q.toString());
  let link = document.getElementById(MARKE_EREIGNIS) as HTMLLinkElement | null;
  if (!link) {
    link = document.createElement("link");
    link.id = MARKE_EREIGNIS;
    link.rel = "stylesheet";
    document.head.appendChild(link);
  }
  if (link.getAttribute("href") !== href) link.setAttribute("href", href);
}

/** Lädt das wirksame Erscheinungsbild; stand erzwingt ein Neuladen. */
export function useMarkeLaden(mandant: string, stand: number): MarkeInfo {
  const [m, setM] = useState<MarkeInfo>(leereMarke);
  useEffect(() => {
    let aktiv = true;
    const q = mandant ? "?mandant=" + encodeURIComponent(mandant) : "";
    api<MarkeInfo>("GET", "/api/v1/marke" + q)
      .then((x) => {
        if (!aktiv) return;
        setM({ ...leereMarke, ...x, dateien: x.dateien ?? {} });
        setzeStil(x.mandant, String(stand) + (x.logo.sha256 ?? ""));
        setzeFavicon(x);
      })
      .catch(() => setzeStil("", String(stand)));
    return () => {
      aktiv = false;
    };
  }, [mandant, stand]);
  return m;
}

/** Eigenes Favicon (sonst das der Familie). */
function setzeFavicon(m: MarkeInfo) {
  const link = document.querySelector('link[rel="icon"]') as HTMLLinkElement | null;
  if (!link) return;
  if (!link.dataset.familie) link.dataset.familie = link.getAttribute("href") ?? "";
  if (m.dateien?.favicon) {
    link.setAttribute("href", dateiAdresse(m, "favicon"));
    link.removeAttribute("type");
  } else if (link.getAttribute("href") !== link.dataset.familie) {
    link.setAttribute("href", link.dataset.familie);
    link.setAttribute("type", "image/svg+xml");
  }
}

/** Adresse einer Datei des Erscheinungsbilds (Favicon, Bild der Anmeldeseite). */
export function dateiAdresse(m: MarkeInfo, art: "favicon" | "anmeldebild"): string {
  const q = new URLSearchParams();
  if (m.mandant) q.set("mandant", m.mandant);
  q.set("v", (m.dateien?.[art] ?? "").slice(0, 16));
  return adresse("/api/v1/marke/datei/" + art + "?" + q.toString());
}

export function logoAdresse(m: MarkeInfo, dunkel: boolean): string {
  const q = new URLSearchParams();
  if (m.mandant) q.set("mandant", m.mandant);
  if (dunkel && m.logo.dunkel) q.set("dunkel", "1");
  q.set("v", m.logo.sha256 ?? "");
  return adresse("/api/v1/marke/logo?" + q.toString());
}

/** Signal, dass sich das Erscheinungsbild geändert hat (nach dem Speichern). */
export const markeGeaendert = () => window.dispatchEvent(new Event(MARKE_EREIGNIS));
