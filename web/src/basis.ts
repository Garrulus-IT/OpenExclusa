// SPDX-License-Identifier: AGPL-3.0-only

// Basis-Pfad: OpenExclusa kann unter einem Unterpfad laufen (z. B.
// https://firma.example/inventar/). Der Server nennt ihn in <meta name="basis">;
// leer heißt Wurzel. Alle eigenen Adressen gehen durch adresse(), Pfade für
// das Routing im Browser durch innerhalb().

let gemerkt: string | null = null;

export function basis(): string {
  if (gemerkt === null) {
    // Ohne document (Tests in Node): Wurzel.
    const meta = typeof document === "undefined" ? null : document.querySelector<HTMLMetaElement>('meta[name="basis"]');
    gemerkt = meta?.content ?? "";
  }
  return gemerkt;
}

// adresse: eigener Pfad ab „/“ → Pfad mit Basis. Fremde Adressen bleiben.
export function adresse(pfad: string): string {
  return pfad.startsWith("/") && !pfad.startsWith("//") ? basis() + pfad : pfad;
}

// innerhalb: Pfad der Seite ohne Basis, für das Routing.
export function innerhalb(pfad: string = window.location.pathname): string {
  const b = basis();
  if (!b) return pfad;
  if (pfad === b) return "/";
  return pfad.startsWith(b + "/") ? pfad.slice(b.length) : pfad;
}

// sicheresZiel: Ziel nach der Anmeldung (?weiter=…) nur, wenn es auf dieser
// Seite bleibt. Prüft das Ergebnis des URL-Parsers, nicht den Text: Browser
// entfernen Tabulator und Zeilenumbrüche, aus „/<Tab>/x“ wird so „//x“.
export function sicheresZiel(ziel: string | null): string {
  if (!ziel || !ziel.startsWith("/")) return "/";
  const hier = "https://ziel.invalid";
  let u: URL;
  try {
    u = new URL(ziel, hier);
  } catch {
    return "/";
  }
  return u.origin === hier ? u.pathname + u.search + u.hash : "/";
}

// Pfad für Cookies der Oberfläche (wie der Server).
export function keksPfad(): string {
  return basis() ? basis() + "/" : "/";
}
