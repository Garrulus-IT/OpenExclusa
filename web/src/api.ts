// SPDX-License-Identifier: AGPL-3.0-only

// Zugriff auf die API. Die Sitzung steckt in einem HttpOnly-Cookie, an das
// dieses Skript nicht herankommt. Das CSRF-Token liegt nur im Arbeitsspeicher
// und wird nach dem Neuladen über /api/v1/ich neu geholt.

import { adresse } from "./basis";

let csrfToken = "";
let sprache = "";

/** Sprache der Oberfläche; der Server schreibt Meldungen in dieser Sprache. */
export function setSprache(s: string) {
  sprache = s === "en" ? "en" : s === "de" ? "de" : "";
}

/** Kopfzeilen, die jede Anfrage trägt. */
export function grundKopf(): Record<string, string> {
  return sprache ? { "X-Sprache": sprache } : {};
}

export function setCsrf(token: string | undefined) {
  csrfToken = token ?? "";
}

/** CSRF-Token für Anfragen ohne api() (Upload mit rohen Bytes). */
export function csrf(): string {
  return csrfToken;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public body: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = grundKopf();
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let res: Response;
  try {
    res = await fetch(adresse(path), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "Netzwerk");
  }
  if (res.status === 204) return undefined as T;
  let data: Record<string, unknown> = {};
  try {
    data = await res.json();
  } catch {
    // Antwort ohne JSON
  }
  if (!res.ok) {
    const msg = typeof data.fehler === "string" ? data.fehler : String(res.status);
    throw new ApiError(res.status, msg, data);
  }
  return data as T;
}

export type Rolle = "admin" | "verwalter" | "leser" | "personal" | "antrag";

export interface MandantWahl {
  id: string;
  name: string;
  rolle?: Rolle | "";
  uebergeordnet_id?: string;
}

export interface Ich {
  id: string;
  email: string;
  anzeigename: string;
  sprache: "de" | "en";
  mandanten: MandantWahl[];
  admin: boolean;
  hauptadmin: boolean;
  betreiber: boolean;
  zwei_faktor_aktiv: boolean;
  zwei_faktor_einrichten: boolean;
  wiederherstellungscodes_offen: number;
  csrf: string;
  version: string;
}

export interface Mandant {
  id: string;
  uebergeordnet_id: string | null;
  name: string;
  rolle: string;
}

export interface Konto {
  id: string;
  mandant_id: string;
  email: string;
  anzeigename: string;
  deaktiviert: boolean;
  zwei_faktor_aktiv: boolean;
  sprache: string;
  rollen: { mandant_id: string; rolle: Rolle }[];
}

export interface Benennung {
  one: string;
  many?: string;
}

export interface AuditEintrag {
  seq: number;
  zeit: string;
  mandant: string | null;
  wer: string | null;
  wer_id: string | null;
  aktion: string;
  details: Record<string, unknown>;
}

/** Wie api(), liefert aber eine Datei (PDF, CSV) als Blob. */
export async function apiDatei(method: string, path: string, body?: unknown): Promise<Blob> {
  const headers: Record<string, string> = grundKopf();
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let res: Response;
  try {
    res = await fetch(adresse(path), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "Netzwerk");
  }
  if (!res.ok) {
    let msg = String(res.status);
    try {
      const data = (await res.json()) as Record<string, unknown>;
      if (typeof data.fehler === "string") msg = data.fehler;
    } catch {
      // keine JSON-Antwort
    }
    throw new ApiError(res.status, msg);
  }
  return res.blob();
}
