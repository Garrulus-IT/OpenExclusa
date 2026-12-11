// SPDX-License-Identifier: AGPL-3.0-only

// Eintrittsmeldungen aus einer Datei (CSV): Datei wählen, Spalten zuordnen,
// Vorschau je Zeile, Import. Der Server liest und prüft; der Browser zeigt nur.
// Dazu: Kennungen für Einheiten, „Text einfügen“ für die Maske und die Wahl
// einer Person beim Weiterleiten.

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "./api";
import { zerlege, type Zerlegt } from "./einfuegen";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { ouPfad } from "./Verzeichnis";
import { Zst, type ZstForm } from "./Zustand";

const FELDER = ["vorname", "nachname", "beginn", "befristet_bis", "personalnummer", "titel", "einheit", "hinweis"] as const;
type Feld = (typeof FELDER)[number];
const PFLICHT: Feld[] = ["vorname", "nachname", "beginn"];

interface Zeile {
  zeile: number;
  werte: Partial<Record<Feld, string>>;
  ergebnis: "anlegen" | "klaeren" | "fehler" | "angelegt" | "nicht_gewaehlt";
  grund?: string;
  meldung?: string;
  einheit?: string;
  nummer?: number;
}

interface Vorschau {
  trennzeichen: string;
  zeichensatz: string;
  kopf: string[] | null;
  spalten: number;
  zeilen_gesamt: number;
  beispiel: string[][];
  zuordnung: Partial<Record<Feld, number>>;
  hinweis?: string;
  schon_importiert_am?: string;
  zeilen?: Zeile[];
}

interface Ergebnis {
  zeilen: Zeile[];
  angelegt: number;
  zu_klaeren: number;
  fehler: number;
  nicht_gewaehlt: number;
}

function base64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function zustand(z: Zeile, t: T): { form: ZstForm; text: string } {
  switch (z.ergebnis) {
    case "anlegen":
      return { form: "ok", text: t("import.z_anlegen") };
    case "angelegt":
      return { form: "ok", text: t("import.z_angelegt", z.nummer ?? "") };
    case "klaeren":
      return { form: "warn", text: t(z.nummer ? "import.z_geklaert" : "import.z_klaeren", z.nummer ?? "", t("import.grund_" + (z.grund || "sonst"))) };
    case "nicht_gewaehlt":
      return { form: "aus", text: t("import.z_nicht") };
    default:
      return { form: "krit", text: t("import.z_fehler", z.meldung ?? "") };
  }
}

// Vorlage: Überschriften und eine Beispielzeile, im Browser erzeugt.
function vorlage(t: T): string {
  const kopf = FELDER.map((f) => t("import.f_" + f));
  return "﻿" + kopf.join(";") + "\r\n" + ["Lena", "Lustig", "01.03.2027", "", "P-4711", t("import.vorlage_stelle"), "40", ""].join(";") + "\r\n";
}

export function Import({ mandant, onFertig }: { mandant: string; onFertig: () => void }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const [datei, setDatei] = useState<{ name: string; inhalt: string } | null>(null);
  const [trennzeichen, setTrennzeichen] = useState("");
  const [zeichensatz, setZeichensatz] = useState("");
  const [kopfzeile, setKopfzeile] = useState(true);
  const [v, setV] = useState<Vorschau | null>(null);
  const [wahl, setWahl] = useState<Set<number>>(new Set());
  const [ergebnis, setErgebnis] = useState<Ergebnis | null>(null);
  const [laeuft, setLaeuft] = useState(false);
  const [runde, setRunde] = useState(0); // nach jedem Import ein frisches Dateifeld
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();

  const vorschau = useCallback(
    (d: { name: string; inhalt: string }, opt: { trennzeichen: string; zeichensatz: string; kopfzeile: boolean; zuordnung?: Partial<Record<Feld, number>> }) =>
      ausfuehren(async () => {
        const r = await api<Vorschau>("POST", `/api/v1/mitteilungen/${mandant}/import/vorschau`, { datei: d.name, inhalt: d.inhalt, ...opt });
        setV(r);
        setWahl(new Set((r.zeilen ?? []).filter((z) => z.ergebnis !== "fehler").map((z) => z.zeile)));
      }),
    [ausfuehren, mandant],
  );

  const waehlen = async (f: File | undefined) => {
    setErgebnis(null);
    setV(null);
    setDatei(null);
    if (!f) return;
    if (f.size > 1 << 20) {
      void ausfuehren(async () => {
        throw new ApiError(400, t("import.zu_gross"));
      });
      return;
    }
    const d = { name: f.name, inhalt: base64(new Uint8Array(await f.arrayBuffer())) };
    setDatei(d);
    setTrennzeichen("");
    setZeichensatz("");
    setKopfzeile(true);
    void vorschau(d, { trennzeichen: "", zeichensatz: "", kopfzeile: true });
  };

  const neu = (opt: Partial<{ trennzeichen: string; zeichensatz: string; kopfzeile: boolean; zuordnung: Partial<Record<Feld, number>> }>) => {
    if (!datei) return;
    const o = { trennzeichen, zeichensatz, kopfzeile, zuordnung: v?.zuordnung, ...opt };
    // Anderes Trennzeichen, anderer Zeichensatz oder andere Kopfzeile: Die Spalten sind andere, also neu vorschlagen lassen.
    if (opt.zuordnung === undefined) delete o.zuordnung;
    void vorschau(datei, o);
  };

  const importieren = (bestaetigt: boolean) => {
    if (!datei || !v?.zeilen) return;
    setLaeuft(true);
    void ausfuehren(async () => {
      try {
        const r = await api<Ergebnis>("POST", `/api/v1/mitteilungen/${mandant}/import`, {
          datei: datei.name,
          inhalt: datei.inhalt,
          trennzeichen: v.trennzeichen,
          zeichensatz: v.zeichensatz,
          kopfzeile,
          zuordnung: v.zuordnung,
          zeilen: [...wahl],
          bestaetigt,
        });
        setErgebnis(r);
        setV(null);
        setDatei(null);
        setRunde((n) => n + 1);
        onFertig();
      } finally {
        setLaeuft(false);
      }
    });
  };

  const zeilen = ergebnis?.zeilen ?? v?.zeilen;
  const gueltig = (v?.zeilen ?? []).filter((z) => z.ergebnis !== "fehler");
  const fehler = (v?.zeilen ?? []).length - gueltig.length;
  const gewaehlt = gueltig.filter((z) => wahl.has(z.zeile)).length;
  const spalten = v ? Array.from({ length: v.spalten }, (_, i) => i) : [];
  const spaltenName = (i: number) => (v?.kopf?.[i] ? v.kopf[i] : t("import.spalte", i + 1));

  return (
    <section className="panel formular import">
      <h2>{t("import.titel")}</h2>
      <p className="leise">{t("import.text")}</p>
      <div className="reihe">
        <label className="feld import-datei">
          <span>{t("import.datei")}</span>
          <input
            key={runde}
            type="file"
            accept=".csv,.txt,text/csv,text/plain"
            onChange={(e) => {
              void waehlen(e.target.files?.[0]);
            }}
          />
        </label>
        <a className="knopf klein" download={t("import.vorlage_name")} href={"data:text/csv;charset=utf-8," + encodeURIComponent(vorlage(t))}>
          {t("import.vorlage")}
        </a>
      </div>
      {anzeige}

      {v && datei && (
        <>
          {v.schon_importiert_am && (
            <p className="meldung warnung" role="status">
              <Zst form="warn" text={t("import.schon", datum(v.schon_importiert_am, sprache))} />
            </p>
          )}
          <div className="unterpanel">
            <h3>{t("import.lesen")}</h3>
            <div className="raster-2">
              <label className="feld">
                <span>{t("import.trennzeichen")}</span>
                <select
                  value={v.trennzeichen}
                  onChange={(e) => {
                    setTrennzeichen(e.target.value);
                    neu({ trennzeichen: e.target.value });
                  }}
                >
                  <option value=";">{t("import.tz_semikolon")}</option>
                  <option value=",">{t("import.tz_komma")}</option>
                  <option value={"\t"}>{t("import.tz_tab")}</option>
                </select>
              </label>
              <label className="feld">
                <span>{t("import.zeichensatz")}</span>
                <select
                  value={v.zeichensatz}
                  onChange={(e) => {
                    setZeichensatz(e.target.value);
                    neu({ zeichensatz: e.target.value });
                  }}
                >
                  <option value="utf-8">UTF-8</option>
                  <option value="windows-1252">Windows-1252</option>
                </select>
              </label>
              <label className="haken-feld import-kopf">
                <input
                  type="checkbox"
                  checked={kopfzeile}
                  onChange={(e) => {
                    setKopfzeile(e.target.checked);
                    neu({ kopfzeile: e.target.checked });
                  }}
                />
                <span>{t("import.kopfzeile")}</span>
              </label>
            </div>
            <h3>{t("import.zuordnung")}</h3>
            <p className="leise">{t("import.zuordnung_text")}</p>
            <div className="raster-2">
              {FELDER.map((f) => (
                <label className="feld" key={f}>
                  <span>
                    {t("import.f_" + f)}
                    {PFLICHT.includes(f) && " *"}
                  </span>
                  <select
                    value={v.zuordnung[f] ?? -1}
                    onChange={(e) => {
                      const z = { ...v.zuordnung };
                      const i = Number(e.target.value);
                      // Jede Spalte nur einmal: Wer sie neu vergibt, nimmt sie dem alten Feld.
                      for (const k of FELDER) if (z[k] === i) delete z[k];
                      if (i >= 0) z[f] = i;
                      else delete z[f];
                      neu({ zuordnung: z });
                    }}
                  >
                    <option value={-1}>{t("import.nicht_belegt")}</option>
                    {spalten.map((i) => (
                      <option key={i} value={i}>
                        {spaltenName(i)}
                        {v.beispiel[0]?.[i] ? ` (${t("import.zb", v.beispiel[0][i].slice(0, 24))})` : ""}
                      </option>
                    ))}
                  </select>
                </label>
              ))}
            </div>
            {v.hinweis && (
              <p className="meldung warnung" role="status">
                <Zst form="warn" text={v.hinweis} />
              </p>
            )}
          </div>
        </>
      )}

      {ergebnis && (
        <p className="meldung" role="status">
          <Zst
            form={ergebnis.fehler > 0 ? "warn" : "ok"}
            text={t("import.fertig", ergebnis.angelegt, ergebnis.zu_klaeren, ergebnis.fehler, ergebnis.nicht_gewaehlt)}
          />
        </p>
      )}

      {zeilen && (
        <>
          <h3>{ergebnis ? t("import.ergebnis") : t("import.vorschau", (v?.zeilen ?? []).length, fehler)}</h3>
          <div className="tabelle-rahmen">
            <table className="daten import-tabelle">
              <thead>
                <tr>
                  {!ergebnis && (
                    <th scope="col">
                      <input
                        type="checkbox"
                        aria-label={t("import.alle")}
                        checked={gueltig.length > 0 && gewaehlt === gueltig.length}
                        onChange={(e) => setWahl(new Set(e.target.checked ? gueltig.map((z) => z.zeile) : []))}
                      />
                    </th>
                  )}
                  <th scope="col">{t("import.zeile")}</th>
                  <th scope="col">{t("import.person")}</th>
                  <th scope="col">{t("import.f_beginn")}</th>
                  <th scope="col">{t("import.f_einheit")}</th>
                  <th scope="col">{t("import.was")}</th>
                </tr>
              </thead>
              <tbody>
                {zeilen.map((z) => {
                  const zs = zustand(z, t);
                  return (
                    <tr key={z.zeile} className={ergebnis ? "ohne-wahl" : undefined}>
                      {!ergebnis && (
                        <td className="imp-wahl">
                          <input
                            type="checkbox"
                            aria-label={t("import.zeile_waehlen", z.zeile)}
                            disabled={z.ergebnis === "fehler"}
                            checked={z.ergebnis !== "fehler" && wahl.has(z.zeile)}
                            onChange={(e) => {
                              const n = new Set(wahl);
                              if (e.target.checked) n.add(z.zeile);
                              else n.delete(z.zeile);
                              setWahl(n);
                            }}
                          />
                        </td>
                      )}
                      <td className="mono imp-zeile" data-label={t("import.zeile")}>
                        {z.zeile}
                      </td>
                      <td className="imp-person">
                        <strong>{`${z.werte.vorname ?? ""} ${z.werte.nachname ?? ""}`.trim() || "–"}</strong>
                        {(z.werte.titel || z.werte.personalnummer) && (
                          <small className="block leise">{[z.werte.titel, z.werte.personalnummer].filter(Boolean).join(" · ")}</small>
                        )}
                      </td>
                      <td data-label={t("import.f_beginn")}>{z.werte.beginn ?? "–"}</td>
                      <td data-label={t("import.f_einheit")}>{z.einheit ? ouPfad(z.einheit) : z.werte.einheit ? t("mitt.nur_text", z.werte.einheit) : "–"}</td>
                      <td className="imp-was">
                        <span className="import-zustand">
                          <Zst form={zs.form} text={zs.text} />
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
      {v?.zeilen && (
        <div className="reihe">
          <button
            type="button"
            className="knopf voll"
            disabled={gewaehlt === 0 || laeuft}
            onClick={() =>
              v.schon_importiert_am
                ? fragen(t("import.frage_schon", datum(v.schon_importiert_am, sprache)), t("import.trotzdem"), () => importieren(true))
                : importieren(false)
            }
          >
            {laeuft ? t("import.laeuft") : t("import.importieren", gewaehlt)}
          </button>
          {fehler > 0 && <span className="leise">{t("import.fehler_bleiben", fehler)}</span>}
        </div>
      )}
      {element}
    </section>
  );
}

// --- Kennungen für Einheiten -------------------------------------------------

interface Kennung {
  id: string;
  kennung: string;
  einheit_id: string;
  dn: string;
  unbekannt?: boolean;
}

export function Kennungen({ mandant, einheiten }: { mandant: string; einheiten: { einheit_id: string; dn: string }[] }) {
  const t = useT();
  const [liste, setListe] = useState<Kennung[] | null>(null);
  const [kennung, setKennung] = useState("");
  const [einheit, setEinheit] = useState("");
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const laden = useCallback(async () => {
    const r = await api<{ kennungen: Kennung[] }>("GET", `/api/v1/mitteilungen/${mandant}/kennungen`);
    setListe(r.kennungen);
  }, [mandant]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  return (
    <details className="panel einklappbar">
      <summary>
        <h2>{t("kennung.titel")}</h2>
      </summary>
      <p className="leise">{t("kennung.text")}</p>
      {liste && liste.length === 0 && <p className="leise">{t("kennung.leer")}</p>}
      {liste && liste.length > 0 && (
        <div className="tabelle-rahmen">
          <table className="daten">
            <thead>
              <tr>
                <th scope="col">{t("kennung.kennung")}</th>
                <th scope="col">{t("mitt.f_einheit")}</th>
                <th scope="col">{t("verw.aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {liste.map((k) => (
                <tr key={k.id}>
                  <td className="mono">{k.kennung}</td>
                  <td>
                    {ouPfad(k.dn)}
                    {k.unbekannt && (
                      <span className="block kennung-hinweis">
                        <Zst form="warn" text={t("kennung.unbekannt")} />
                      </span>
                    )}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="klein"
                      onClick={() =>
                        fragen(t("kennung.frage", k.kennung), t("verw.entfernen"), () =>
                          ausfuehren(async () => {
                            await api("DELETE", `/api/v1/mitteilungen/${mandant}/kennungen/${k.id}`);
                            await laden();
                          }, t("kennung.entfernt")),
                        )
                      }
                    >
                      {t("verw.entfernen")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <form
        className="unterpanel formular"
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            await api("POST", `/api/v1/mitteilungen/${mandant}/kennungen`, { kennung: kennung.trim(), einheit_id: einheit });
            setKennung("");
            setEinheit("");
            await laden();
          }, t("kennung.eingetragen"));
        }}
      >
        <h3>{t("kennung.neu")}</h3>
        <div className="raster-2">
          <label className="feld">
            <span>{t("kennung.kennung")}</span>
            <input value={kennung} required maxLength={64} autoComplete="off" onChange={(e) => setKennung(e.target.value)} />
            <small className="leise">{t("kennung.hinweis")}</small>
          </label>
          <label className="feld">
            <span>{t("mitt.f_einheit")}</span>
            <select value={einheit} required onChange={(e) => setEinheit(e.target.value)}>
              <option value="">–</option>
              {einheiten.map((u) => (
                <option key={u.einheit_id} value={u.einheit_id}>
                  {ouPfad(u.dn)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="reihe">
          <button className="knopf">{t("kennung.eintragen")}</button>
        </div>
      </form>
      {anzeige}
      {element}
    </details>
  );
}

// --- Text einfügen -----------------------------------------------------------

export function TextEinfuegen({ onDaten }: { onDaten: (d: Zerlegt["daten"]) => void }) {
  const t = useT();
  const [text, setText] = useState("");
  const [r, setR] = useState<Zerlegt | null>(null);
  return (
    <details className="unterpanel einfuegen">
      <summary>{t("einf.titel")}</summary>
      <label className="feld">
        <span>{t("einf.text")}</span>
        <textarea rows={5} maxLength={20000} value={text} placeholder={t("einf.bsp")} onChange={(e) => setText(e.target.value)} />
      </label>
      <div className="reihe">
        <button
          type="button"
          className="knopf"
          disabled={!text.trim()}
          onClick={() => {
            const z = zerlege(text);
            setR(z);
            if (z.erkannt.length > 0) onDaten(z.daten);
          }}
        >
          {t("einf.uebernehmen")}
        </button>
      </div>
      {r && (
        <div role="status">
          <p>
            <Zst
              form={r.erkannt.length > 0 ? "ok" : "warn"}
              text={
                r.erkannt.length > 0
                  ? t("einf.erkannt", r.erkannt.map((f) => t("mitt.f_" + f)).join(", "))
                  : t("einf.nichts")
              }
            />
          </p>
          {r.uebergangen.length > 0 && (
            <>
              <p className="leise">{t("einf.uebergangen", r.uebergangen.length)}</p>
              <ul className="leise einf-liste">
                {r.uebergangen.map((z, i) => (
                  <li key={i}>{z}</li>
                ))}
              </ul>
            </>
          )}
          <p className="leise">{t("einf.pruefen")}</p>
        </div>
      )}
    </details>
  );
}

// --- Person wählen (Weiterleiten) ---------------------------------------------

export interface Person {
  id: string;
  name: string;
  email: string;
  rolle: string;
}

export function PersonWahl({ mandant, wahl, onWahl }: { mandant: string; wahl: Person | null; onWahl: (p: Person | null) => void }) {
  const t = useT();
  const rollen = (r: string) =>
    r
      .split(", ")
      .filter(Boolean)
      .map((x) => t("konten.rolle_" + x))
      .join(", ");
  const [q, setQ] = useState("");
  const [treffer, setTreffer] = useState<Person[] | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  const suchen = () =>
    ausfuehren(async () => {
      const r = await api<{ personen: Person[] }>("GET", `/api/v1/antraege/${mandant}/personen?q=${encodeURIComponent(q.trim())}`);
      setTreffer(r.personen);
    });
  if (wahl)
    return (
      <p className="schutz-wahl person-wahl">
        <strong>{wahl.name}</strong>
        <small className="block leise">
          {wahl.email} · {rollen(wahl.rolle)}
        </small>
        <button type="button" className="klein" onClick={() => onWahl(null)}>
          {t("person.andere")}
        </button>
      </p>
    );
  return (
    <div className="person-suche">
      <div className="schutz-suche" role="search">
        <label className="feld">
          <span>{t("person.suche")}</span>
          <input
            value={q}
            maxLength={100}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                if (q.trim().length >= 2) void suchen();
              }
            }}
          />
          <small className="leise">{t("person.hinweis")}</small>
        </label>
        <button type="button" className="knopf" disabled={q.trim().length < 2} onClick={() => void suchen()}>
          {t("schutz.suchen")}
        </button>
      </div>
      {anzeige}
      {treffer && treffer.length === 0 && <p className="leise">{t("person.keine")}</p>}
      {treffer && treffer.length > 0 && (
        <ul className="treffer schutz-treffer" aria-label={t("person.treffer")}>
          {treffer.map((p) => (
            <li key={p.id}>
              <button type="button" onClick={() => onWahl(p)}>
                <strong>{p.name}</strong>
                <small>
                  {p.email} · {rollen(p.rolle)}
                </small>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
