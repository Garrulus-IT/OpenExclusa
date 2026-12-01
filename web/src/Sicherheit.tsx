// SPDX-License-Identifier: AGPL-3.0-only

// Sicherheit: Vier-Augen-Prinzip und Drosselung je Mandant, Bestätigungen
// durch eine zweite Person, Konten ohne Antrag, Anker der Audit-Kette.

import { useCallback, useEffect, useRef, useState } from "react";
import { api, apiDatei, ApiError, type Rolle } from "./api";
import { navigiere } from "./App";
import { adresse } from "./basis";
import { datum, useT, useTexte } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { Einmal, ouPfad, type AdKonto } from "./Verzeichnis";
import { Zst } from "./Zustand";

interface Einstellung {
  vier_augen: string[];
  drossel_minute: number;
  drossel_stunde: number;
  eigene: boolean;
  aktionen: string[];
  darf_aendern: boolean;
  vorgabe?: { vier_augen: string[]; drossel_minute: number; drossel_stunde: number };
}

export function SicherheitEinstellungen({ mandant }: { mandant: string }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [e, setE] = useState<Einstellung | null>(null);
  useEffect(() => {
    void ausfuehren(async () => setE(await api<Einstellung>("GET", `/api/v1/ad/${mandant}/sicherheit`)));
  }, [ausfuehren, mandant]);
  if (!e) return null;
  const aus = !e.darf_aendern;
  return (
    <section className="panel">
      <h2>{t("sicher.titel")}</h2>
      <p className="leise">{t("sicher.text")}</p>
      <form
        className="formular"
        onSubmit={(x) => {
          x.preventDefault();
          void ausfuehren(
            () => api("PUT", `/api/v1/ad/${mandant}/sicherheit`, { vier_augen: e.vier_augen, drossel_minute: e.drossel_minute, drossel_stunde: e.drossel_stunde }),
            t("konto.gespeichert"),
          );
        }}
      >
        <fieldset className="gruppen-wahl">
          <legend>{t("sicher.vier_augen")}</legend>
          <div className="haken-gruppe">
            {e.aktionen.map((a) => (
              <label key={a} className="haken-feld">
                <input
                  type="checkbox"
                  disabled={aus || !!e.vorgabe?.vier_augen.includes(a)}
                  checked={e.vier_augen.includes(a)}
                  onChange={(x) => setE({ ...e, vier_augen: x.target.checked ? [...e.vier_augen, a] : e.vier_augen.filter((y) => y !== a) })}
                />
                <span>{t("sicher.aktion_" + a)}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="raster-2">
          <label className="feld">
            <span>{t("sicher.minute")}</span>
            <input type="number" min={1} max={e.vorgabe?.drossel_minute ?? 1000} disabled={aus} value={e.drossel_minute} onChange={(x) => setE({ ...e, drossel_minute: Number(x.target.value) })} />
          </label>
          <label className="feld">
            <span>{t("sicher.stunde")}</span>
            <input type="number" min={1} max={e.vorgabe?.drossel_stunde ?? 10000} disabled={aus} value={e.drossel_stunde} onChange={(x) => setE({ ...e, drossel_stunde: Number(x.target.value) })} />
          </label>
        </div>
        {!e.eigene && <p className="hinweis-text">{t("sicher.geerbt")}</p>}
        {e.vorgabe && <p className="hinweis-text">{t("sicher.vorgabe", e.vorgabe.drossel_minute, e.vorgabe.drossel_stunde)}</p>}
        {!aus && (
          <div className="reihe">
            <button className="knopf voll">{t("verw.speichern")}</button>
          </div>
        )}
      </form>
      {anzeige}
    </section>
  );
}

interface Bestaetigung {
  id: string;
  art: string;
  konto_id?: string;
  konto: string;
  daten: Record<string, unknown>;
  anzeige: { feld: string; alt?: string; wert: string }[];
  von: string;
  beantragt_am: string;
  status: "offen" | "laeuft" | "ausgefuehrt" | "abgelehnt" | "fehler" | "abgelaufen";
  eigene: boolean;
  entschieden_von?: string;
  ergebnis?: { status?: number; fehler?: string };
  abgelaufen: boolean;
}

function form(s: Bestaetigung["status"]) {
  return s === "ausgefuehrt" ? "ok" : s === "fehler" ? "krit" : s === "offen" || s === "laeuft" ? "warn" : "aus";
}

/** Aktionen, die auf eine zweite Person warten (Heute-Seite). */
export function Bestaetigungen({ mandant, rolle, stand }: { mandant: string; rolle: Rolle | ""; stand?: number }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Bestaetigung[]>([]);
  const [kennwort, setKennwort] = useState("");
  const laden = useCallback(async () => {
    setListe((await api<{ bestaetigungen: Bestaetigung[] }>("GET", `/api/v1/ad/${mandant}/bestaetigungen`)).bestaetigungen);
  }, [mandant]);
  useEffect(() => {
    if (rolle === "admin" || rolle === "verwalter") void ausfuehren(laden);
  }, [ausfuehren, laden, rolle, stand]);
  if (liste.length === 0 && !kennwort) return null;
  const offen = liste.filter((b) => b.status === "offen").length;
  return (
    <section className="panel">
      <h2>{t("sicher.bestaetigungen", offen)}</h2>
      <p className="leise">{t("sicher.bestaetigungen_text")}</p>
      {kennwort && <Einmal kennwort={kennwort} t={t} onZu={() => setKennwort("")} />}
      <ul className="liste-schlicht">
        {liste.map((b) => (
          <li key={b.id} className="reihe zwischen">
            <span>
              <strong>{t("sicher.aktion_" + b.art)}</strong> · {b.konto || "–"}
              <small className="block leise">
                {t("sicher.beantragt", b.von || "–", datum(b.beantragt_am, sprache))}
                {typeof b.daten.grund === "string" && b.daten.grund && " · " + b.daten.grund}
                {b.entschieden_von && " · " + t("sicher.entschieden", b.entschieden_von)}
                {b.ergebnis?.fehler && " · " + b.ergebnis.fehler}
              </small>
              {b.status === "offen" && b.anzeige.length > 0 && (
                <dl className="bestaetigung-felder">
                  {b.anzeige.map((f, i) => (
                    <div key={i}>
                      <dt>{t("sicher.feld_" + f.feld) !== "sicher.feld_" + f.feld ? t("sicher.feld_" + f.feld) : f.feld}</dt>
                      <dd>
                        {f.alt !== undefined && f.alt !== f.wert && (
                          <>
                            <del>{f.alt || "–"}</del> →{" "}
                          </>
                        )}
                        {f.wert || "–"}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            </span>
            <span className="reihe">
              <Zst form={form(b.status)} text={b.eigene && b.status === "offen" ? t("sicher.wartet_zweite") : t("sicher.status_" + b.status)} />
              {b.status === "offen" && !b.eigene && !b.abgelaufen && (
                <button
                  type="button"
                  className="knopf klein voll"
                  onClick={() =>
                    fragen(t("sicher.frage_ausfuehren", t("sicher.aktion_" + b.art), b.konto), t("sicher.ausfuehren"), () =>
                      ausfuehren(async () => {
                        const r = await api<{ kennwort?: string }>("POST", `/api/v1/ad/${mandant}/bestaetigungen/${b.id}/ausfuehren`);
                        if (r?.kennwort) setKennwort(r.kennwort);
                        await laden();
                      }, t("sicher.ok_ausgefuehrt")),
                    )
                  }
                >
                  {t("sicher.ausfuehren")}
                </button>
              )}
              {b.status === "offen" && (
                <button
                  type="button"
                  className="klein"
                  onClick={() =>
                    ausfuehren(async () => {
                      await api("POST", `/api/v1/ad/${mandant}/bestaetigungen/${b.id}/ablehnen`);
                      await laden();
                    })
                  }
                >
                  {b.eigene ? t("sicher.zurueckziehen") : t("sicher.ablehnen")}
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>
      {anzeige}
      {element}
    </section>
  );
}

/** Konten der letzten 90 Tage ohne erledigten Antrag (Heute-Seite). */
export function OhneAntrag({ mandant }: { mandant: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const [liste, setListe] = useState<(AdKonto & { leitung?: string })[] | null>(null);
  useEffect(() => {
    api<{ konten: (AdKonto & { leitung?: string })[] }>("GET", `/api/v1/ad/${mandant}/ohne-antrag?tage=90`)
      .then((r) => setListe(r.konten))
      .catch(() => setListe(null));
  }, [mandant]);
  if (!liste || liste.length === 0) return null;
  return (
    <section className="panel">
      <h2>{t("sicher.ohne_antrag", liste.length)}</h2>
      <p className="leise">{t("sicher.ohne_antrag_text")}</p>
      <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("sicher.ohne_antrag", liste.length)}>
        <table className="daten">
          <thead>
            <tr>
              <th>{t("ad.name")}</th>
              <th>{t("ad.ou")}</th>
              <th>{t("sicher.angelegt")}</th>
              <th>{t("sicher.leitung")}</th>
            </tr>
          </thead>
          <tbody>
            {liste.slice(0, 50).map((k) => (
              <tr key={k.id}>
                <td>
                  <a href={adresse("/konten/" + k.id)} onClick={(e) => (e.preventDefault(), navigiere("/konten/" + k.id))}>
                    {k.name || k.anmeldename}
                  </a>
                </td>
                <td>{ouPfad(k.ou)}</td>
                <td>{k.angelegt ? datum(k.angelegt, sprache) : "–"}</td>
                <td>{k.leitung || "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** Anker der Audit-Kette erzeugen und prüfen (Betreiber). */
export function AuditAnker() {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const datei = useRef<HTMLInputElement>(null);
  const [ergebnis, setErgebnis] = useState<{ ergebnis: string; signatur_gueltig: boolean; nummer: number; bruch?: number } | null>(null);
  return (
    <section className="panel">
      <h2>{t("anker.titel")}</h2>
      <p className="leise">{t("anker.text")}</p>
      <div className="reihe">
        <button
          type="button"
          className="knopf voll"
          onClick={() =>
            void ausfuehren(async () => {
              const b = await apiDatei("POST", "/api/v1/audit/anker");
              const text = await b.text();
              const n = (JSON.parse(text) as { nummer: number }).nummer;
              const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
              const a = document.createElement("a");
              a.href = url;
              a.download = `audit-anker-${n}.json`;
              a.click();
              URL.revokeObjectURL(url);
            }, t("anker.ok"))
          }
        >
          {t("anker.erzeugen")}
        </button>
        <button type="button" className="knopf" onClick={() => datei.current?.click()}>
          {t("anker.pruefen")}
        </button>
        <input
          ref={datei}
          type="file"
          accept="application/json,.json"
          className="unsichtbar"
          tabIndex={-1}
          aria-label={t("anker.pruefen")}
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (!f) return;
            const text = await f.text();
            void ausfuehren(async () => {
              let roh: unknown;
              try {
                roh = JSON.parse(text);
              } catch {
                throw new ApiError(400, t("anker.kaputt"));
              }
              setErgebnis(await api("POST", "/api/v1/audit/anker/pruefen", roh));
            });
          }}
        />
      </div>
      {ergebnis && (
        <p className={"meldung" + (ergebnis.ergebnis === "ok" && ergebnis.signatur_gueltig ? "" : " fehler")} role="status">
          {ergebnis.ergebnis === "ok"
            ? t("anker.ergebnis_ok", ergebnis.nummer)
            : t("anker.ergebnis_" + ergebnis.ergebnis, ergebnis.nummer, ergebnis.bruch ?? "")}
          {!ergebnis.signatur_gueltig && " " + t("anker.signatur_falsch")}
        </p>
      )}
      {anzeige}
    </section>
  );
}
