// SPDX-License-Identifier: AGPL-3.0-only

// Anträge: Vorgesetzte (Rolle „antrag“) stellen Eintritt, Austritt oder
// Änderung; Verwalter und Admins bearbeiten. Ein Eintritt führt direkt in
// „Neues Konto“, vorbelegt aus dem Antrag.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { navigiere } from "./App";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { AbgleichListe, ouPfad, type Abgleich } from "./Verzeichnis";

export interface Antrag {
  id: string;
  nummer: number;
  art: "eintritt" | "austritt" | "aenderung";
  status: "offen" | "erledigt" | "abgelehnt" | "zurueckgezogen";
  daten: Record<string, string | boolean>;
  erstellt_am: string;
  von: string;
  von_mail: string;
  eigener: boolean;
  bearbeitet_am?: string;
  bearbeiter?: string;
  antwort?: string;
  konto_id?: string;
}

const FELDER: Record<Antrag["art"], { k: string; art?: "datum" | "text" | "haken" | "ou"; pflicht?: boolean }[]> = {
  eintritt: [
    { k: "vorname", pflicht: true },
    { k: "nachname", pflicht: true },
    { k: "beginn", art: "datum", pflicht: true },
    { k: "befristet_bis", art: "datum" },
    { k: "ou_id", art: "ou" },
    { k: "titel" },
    { k: "abteilung" },
    { k: "telefon" },
    { k: "wie_konto" },
    { k: "gruppen", art: "text" },
    { k: "bemerkung", art: "text" },
  ],
  austritt: [
    { k: "name", pflicht: true },
    { k: "anmeldename" },
    { k: "letzter_tag", art: "datum", pflicht: true },
    { k: "gruppen_entfernen", art: "haken" },
    { k: "bemerkung", art: "text" },
  ],
  aenderung: [
    { k: "name", pflicht: true },
    { k: "anmeldename" },
    { k: "ab", art: "datum" },
    { k: "text", art: "text", pflicht: true },
  ],
};

function tag(v: string | boolean | undefined, sprache: string): string {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return String(v ?? "");
  const [j, m, d] = v.split("-");
  return sprache === "en" ? `${d}/${m}/${j}` : `${d}.${m}.${j}`;
}

export function titelAntrag(a: Antrag, t: T): string {
  const d = a.daten;
  const name = a.art === "eintritt" ? `${d.vorname ?? ""} ${d.nachname ?? ""}`.trim() : String(d.name ?? "");
  return `${t("antrag.art_" + a.art)}: ${name}`;
}

function Zusammenfassung({ a, t, sprache }: { a: Antrag; t: T; sprache: string }) {
  return (
    <dl className="dl">
      {FELDER[a.art]
        .filter((f) => a.daten[f.k] !== undefined && a.daten[f.k] !== "" && f.k !== "ou_id")
        .map((f) => (
          <div className="dl-paar" key={f.k}>
            <dt>{t("antrag.f_" + f.k)}</dt>
            <dd className={f.art === "text" ? "notiz-text" : undefined}>
              {f.art === "haken" ? (a.daten[f.k] ? t("antrag.ja") : t("antrag.nein")) : f.art === "datum" ? tag(a.daten[f.k], sprache) : String(a.daten[f.k])}
            </dd>
          </div>
        ))}
      {typeof a.daten.ou === "string" && a.daten.ou && (
        <div className="dl-paar">
          <dt>{t("antrag.f_ou_id")}</dt>
          <dd>{ouPfad(a.daten.ou)}</dd>
        </div>
      )}
    </dl>
  );
}

function Status({ a, t }: { a: Antrag; t: T }) {
  const form = { offen: "warn", erledigt: "ok", abgelehnt: "krit", zurueckgezogen: "aus" }[a.status];
  return (
    <span className={"zst ad-" + form}>
      <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
        {form === "ok" && <circle cx="6" cy="6" r="5" />}
        {form === "krit" && <path d="M3.5 1h5L11 3.5v5L8.5 11h-5L1 8.5v-5z" />}
        {form === "warn" && <path d="M6 1l5 10H1z" />}
        {form === "aus" && <circle cx="6" cy="6" r="4.2" fill="none" strokeWidth="1.6" />}
      </svg>
      {t("antrag.status_" + a.status)}
    </span>
  );
}

export function Antraege({ mandant, rolle }: { mandant: string; rolle: string }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const bearbeitet = rolle === "admin" || rolle === "verwalter";
  const [liste, setListe] = useState<Antrag[] | null>(null);
  const [filter, setFilter] = useState(bearbeitet ? "offen" : "");
  const [neu, setNeu] = useState<Antrag["art"] | "">(bearbeitet ? "" : "eintritt");
  const [antwort, setAntwort] = useState<Record<string, string>>({});
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const laden = useCallback(async () => {
    const r = await api<{ antraege: Antrag[] }>("GET", `/api/v1/antraege/${mandant}${filter ? "?status=" + filter : ""}`);
    setListe(r.antraege);
  }, [mandant, filter]);
  useEffect(() => {
    ausfuehren(laden);
  }, [laden, ausfuehren]);
  const entscheiden = (a: Antrag, status: "erledigt" | "abgelehnt") =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/entscheiden`, { status, antwort: antwort[a.id] ?? "" });
      await laden();
    }, t("antrag.ok_" + status));
  return (
    <div className="seite">
      <section className="panel">
        <div className="kopfzeile">
          <h2>{bearbeitet ? t("antrag.titel_bearbeiten") : t("antrag.titel_meine")}</h2>
          <div className="reihe">
            {bearbeitet && (
              <select aria-label={t("antrag.filter")} value={filter} onChange={(e) => setFilter(e.target.value)}>
                <option value="offen">{t("antrag.status_offen")}</option>
                <option value="">{t("antrag.alle")}</option>
                <option value="erledigt">{t("antrag.status_erledigt")}</option>
                <option value="abgelehnt">{t("antrag.status_abgelehnt")}</option>
              </select>
            )}
            {(["eintritt", "austritt", "aenderung"] as const).map((art) => (
              <button key={art} type="button" className={"klein" + (neu === art ? " voll" : "")} onClick={() => setNeu(neu === art ? "" : art)}>
                {t("antrag.neu_" + art)}
              </button>
            ))}
          </div>
        </div>
        <p className="leise">{bearbeitet ? t("antrag.text_bearbeiten") : t("antrag.text_meine")}</p>
        {anzeige}
      </section>
      {neu && (
        <AntragFormular
          key={neu}
          mandant={mandant}
          art={neu}
          onFertig={() => {
            setNeu(bearbeitet ? "" : neu);
            ausfuehren(laden, t("antrag.ok_gestellt"));
          }}
        />
      )}
      {liste && liste.length === 0 && (
        <section className="panel leer">
          <p>{t("antrag.leer")}</p>
        </section>
      )}
      {liste?.map((a) => (
        <section className="panel antrag" key={a.id}>
          <div className="kopfzeile">
            <h3>
              <span className="leise mono">#{a.nummer}</span> {titelAntrag(a, t)}
            </h3>
            <Status a={a} t={t} />
          </div>
          <p className="leise klein-text">
            {t("antrag.gestellt_von", a.von || "–", datum(a.erstellt_am, sprache))}
            {a.bearbeitet_am && " · " + t("antrag.bearbeitet_von", a.bearbeiter || "–", datum(a.bearbeitet_am, sprache))}
          </p>
          <Zusammenfassung a={a} t={t} sprache={sprache} />
          {a.status === "offen" && bearbeitet && a.art === "eintritt" && <AbgleichLaden mandant={mandant} id={a.id} />}
          {a.antwort && (
            <p className="hinweis-text">
              {t("antrag.antwort")}: {a.antwort}
            </p>
          )}
          {a.status === "offen" && bearbeitet && (
            <div className="stapel">
              <div className="reihe">
                {a.art === "eintritt" && (
                  <button type="button" className="knopf voll" onClick={() => navigiere("/eintritt?antrag=" + a.id)}>
                    {t("antrag.konto_anlegen")}
                  </button>
                )}
                {a.art !== "eintritt" && (
                  <button
                    type="button"
                    className="knopf voll"
                    onClick={() => navigiere("/konten?" + new URLSearchParams({ q: String(a.daten.anmeldename || a.daten.name || "") }))}
                  >
                    {t("antrag.konto_suchen")}
                  </button>
                )}
              </div>
              <label className="feld">
                <span>{t("antrag.antwort")}</span>
                <input value={antwort[a.id] ?? ""} maxLength={1000} onChange={(e) => setAntwort({ ...antwort, [a.id]: e.target.value })} />
              </label>
              <div className="reihe">
                <button type="button" className="knopf" onClick={() => entscheiden(a, "erledigt")}>
                  {t("antrag.erledigt")}
                </button>
                <button
                  type="button"
                  className="knopf gefahr"
                  onClick={() =>
                    (antwort[a.id] ?? "").trim()
                      ? fragen(t("antrag.frage_ablehnen", titelAntrag(a, t)), t("antrag.ablehnen"), () => entscheiden(a, "abgelehnt"))
                      : ausfuehren(async () => {
                          throw new Error(t("antrag.grund_noetig"));
                        })
                  }
                >
                  {t("antrag.ablehnen")}
                </button>
              </div>
            </div>
          )}
          {a.status === "offen" && a.eigener && (
            <div className="reihe">
              <button
                type="button"
                className="klein"
                onClick={() =>
                  fragen(t("antrag.frage_zurueck"), t("antrag.zurueckziehen"), () =>
                    ausfuehren(async () => {
                      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/zurueckziehen`, {});
                      await laden();
                    }),
                  )
                }
              >
                {t("antrag.zurueckziehen")}
              </button>
            </div>
          )}
        </section>
      ))}
      {element}
    </div>
  );
}

function AntragFormular({ mandant, art, onFertig }: { mandant: string; art: Antrag["art"]; onFertig: () => void }) {
  const t = useT();
  const [d, setD] = useState<Record<string, string | boolean>>(art === "austritt" ? { gruppen_entfernen: true } : {});
  const [ziele, setZiele] = useState<{ ou_id: string; dn: string }[]>([]);
  const { ausfuehren, anzeige } = useMeldung(t);
  useEffect(() => {
    if (art !== "eintritt") return;
    api<{ ziele: { ou_id: string; dn: string }[] }>("GET", `/api/v1/antraege/${mandant}/ziele`)
      .then((r) => setZiele(r.ziele))
      .catch(() => setZiele([]));
  }, [mandant, art]);
  return (
    <form
      className="panel formular"
      onSubmit={(e) => {
        e.preventDefault();
        const daten: Record<string, string | boolean> = {};
        for (const [k, v] of Object.entries(d)) if (v !== "") daten[k] = v;
        if (typeof daten.ou_id === "string") daten.ou = ziele.find((z) => z.ou_id === daten.ou_id)?.dn ?? "";
        ausfuehren(async () => {
          await api("POST", `/api/v1/antraege/${mandant}`, { art, daten });
          setD({});
          onFertig();
        });
      }}
    >
      <h2>{t("antrag.neu_" + art)}</h2>
      <div className="raster-2">
        {FELDER[art]
          .filter((f) => f.art !== "text" && f.art !== "haken")
          .map((f) => (
            <label className="feld" key={f.k}>
              <span>
                {t("antrag.f_" + f.k)}
                {f.pflicht && " *"}
              </span>
              {f.art === "ou" ? (
                <select value={String(d[f.k] ?? "")} onChange={(e) => setD({ ...d, [f.k]: e.target.value })}>
                  <option value="">{t("antrag.ou_egal")}</option>
                  {ziele.map((z) => (
                    <option key={z.ou_id} value={z.ou_id}>
                      {ouPfad(z.dn)}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  type={f.art === "datum" ? "date" : "text"}
                  required={f.pflicht}
                  maxLength={128}
                  value={String(d[f.k] ?? "")}
                  onChange={(e) => setD({ ...d, [f.k]: e.target.value })}
                />
              )}
            </label>
          ))}
      </div>
      {FELDER[art]
        .filter((f) => f.art === "text")
        .map((f) => (
          <label className="feld" key={f.k}>
            <span>
              {t("antrag.f_" + f.k)}
              {f.pflicht && " *"}
            </span>
            <textarea rows={3} maxLength={1000} required={f.pflicht} value={String(d[f.k] ?? "")} onChange={(e) => setD({ ...d, [f.k]: e.target.value })} />
          </label>
        ))}
      {FELDER[art]
        .filter((f) => f.art === "haken")
        .map((f) => (
          <label className="haken-feld" key={f.k}>
            <input type="checkbox" checked={!!d[f.k]} onChange={(e) => setD({ ...d, [f.k]: e.target.checked })} />
            <span>{t("antrag.f_" + f.k)}</span>
          </label>
        ))}
      {anzeige}
      <div className="reihe">
        <button className="knopf voll">{t("antrag.absenden")}</button>
      </div>
    </form>
  );
}

/** Abweichungen von der Vorlage, für Verwalter (braucht das Verzeichnis). */
function AbgleichLaden({ mandant, id }: { mandant: string; id: string }) {
  const t = useT();
  const [a, setA] = useState<Abgleich | null>(null);
  useEffect(() => {
    api<Abgleich>("GET", `/api/v1/antraege/${mandant}/${id}/abgleich`)
      .then(setA)
      .catch(() => setA(null));
  }, [mandant, id]);
  return a ? <AbgleichListe a={a} t={t} /> : null;
}
