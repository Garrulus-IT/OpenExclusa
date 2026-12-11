// SPDX-License-Identifier: AGPL-3.0-only

// Vorgang aus einer Eintrittsmeldung: Formular der Leitung (feste
// Angaben von HR, Berechtigungen der eigenen Einheit als Kästchen,
// Sonderwünsche) und Bearbeitung durch die IT (Entscheidung je Position,
// Rückfrage, Annahme, Ablehnung, Weiterleitung, interne Notiz, Verlauf).

import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "./api";
import { navigiere } from "./App";
import { adresse } from "./basis";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { heute, ouPfad, type Abgleich } from "./Verzeichnis";
import type { Antrag } from "./Antraege";
import { PersonWahl, type Person } from "./Import";

// --- Zustand als Zeichen und Wort --------------------------------------------

type Form = "ok" | "ring" | "warn" | "krit" | "aus" | "warten" | "frage";

const FORM_ANTRAG: Record<string, [Form, string]> = {
  bei_leitung: ["warten", "ad-wartung"],
  offen: ["warn", "ad-warn"],
  rueckfrage: ["frage", "ad-wartung"],
  angenommen: ["ring", "ad-ok"],
  erledigt: ["ok", "ad-ok"],
  abgelehnt: ["krit", "ad-krit"],
  zurueckgezogen: ["aus", "ad-aus"],
};

const FORM_MITTEILUNG: Record<string, [Form, string]> = {
  zu_klaeren: ["warn", "ad-warn"],
  zugeordnet: ["ok", "ad-ok"],
  verworfen: ["aus", "ad-aus"],
  storniert: ["aus", "ad-aus"],
};

function FormZeichen({ form }: { form: Form }) {
  return (
    <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
      {form === "ok" && <circle cx="6" cy="6" r="5" />}
      {form === "ring" && <circle cx="6" cy="6" r="4.2" className="strich" strokeWidth="1.8" />}
      {form === "krit" && <path d="M3.5 1h5L11 3.5v5L8.5 11h-5L1 8.5v-5z" />}
      {form === "warn" && <path d="M6 1l5 10H1z" />}
      {form === "aus" && <circle cx="6" cy="6" r="4.2" className="strich" strokeWidth="1.6" />}
      {form === "warten" && <rect x="1.6" y="1.6" width="8.8" height="8.8" className="strich" strokeWidth="1.6" strokeDasharray="2.2 1.6" />}
      {form === "frage" && <path d="M6 .8 11.2 6 6 11.2.8 6z" />}
    </svg>
  );
}

export function ZustandAntrag({ status, t }: { status: string; t: T }) {
  const [form, klasse] = FORM_ANTRAG[status] ?? ["aus", "ad-aus"];
  return (
    <span className={"zst " + klasse}>
      <FormZeichen form={form} />
      {t("antrag.status_" + status)}
    </span>
  );
}

export function ZustandMitteilung({ status, t }: { status: string; t: T }) {
  const [form, klasse] = FORM_MITTEILUNG[status] ?? ["aus", "ad-aus"];
  return (
    <span className={"zst " + klasse}>
      <FormZeichen form={form} />
      {t("mitt.status_" + status)}
    </span>
  );
}

export function tagText(v: unknown, sprache: string): string {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}/.test(v)) return String(v ?? "");
  const [j, m, d] = v.slice(0, 10).split("-");
  return sprache === "en" ? `${d}/${m}/${j}` : `${d}.${m}.${j}`;
}

/** Erster Arbeitstag in weniger als fünf Tagen. */
export function eilig(beginn: unknown): boolean {
  if (typeof beginn !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(beginn)) return false;
  const tage = (Date.parse(beginn) - Date.parse(heute())) / 86400000;
  return tage < 5;
}

export function Eilig({ t }: { t: T }) {
  return (
    <span className="zst ad-krit eilig">
      <FormZeichen form="warn" />
      {t("vorgang.eilig")}
    </span>
  );
}

// --- Daten -------------------------------------------------------------------

interface AngebotEintrag {
  id: string;
  herkunft: "katalog" | "postfach";
  art: string;
  name: string;
  beschreibung: string;
  einheit: string;
  grundausstattung: boolean;
}

interface Position {
  id: string;
  herkunft: "katalog" | "postfach" | "sonderwunsch";
  eintrag_id?: string;
  name?: string;
  art?: string;
  text?: string;
  begruendung?: string;
  entscheidung: "offen" | "angenommen" | "gestrichen";
  notiz?: string;
  zustimmung?: string;
  gruppe_id?: string;
}

interface VerlaufEintrag {
  art: string;
  text?: string;
  sichtbar: "alle" | "it";
  von?: string;
  am: string;
}

interface Formular {
  antrag: Antrag;
  fest: Record<string, string>;
  it: boolean;
  angebot?: AngebotEintrag[];
  weitere_standard?: number;
  positionen: Position[];
  verlauf: VerlaufEintrag[];
}

const ARTEN = ["laufwerk", "postfach", "programm", "verteiler", "sonstiges"];

// --- Seite -------------------------------------------------------------------

export function Vorgang({ mandant, id }: { mandant: string; id: string }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const [f, setF] = useState<Formular | null>(null);
  const [fehlt, setFehlt] = useState(false);
  const { ausfuehren, anzeige } = useMeldung(t);
  const laden = useCallback(async () => {
    try {
      setF(await api<Formular>("GET", `/api/v1/antraege/${mandant}/${id}/formular`));
    } catch (e) {
      setFehlt(true);
      throw e;
    }
  }, [mandant, id]);
  useEffect(() => {
    ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (fehlt && !f)
    return (
      <div className="seite">
        <section className="panel leer">
          <h2>{t("vorgang.nicht_gefunden")}</h2>
          <p>{t("vorgang.nicht_gefunden_text")}</p>
          <p>
            <a href={adresse("/antraege")} onClick={(e) => (e.preventDefault(), navigiere("/antraege"))}>
              {t("vorgang.zur_liste")}
            </a>
          </p>
        </section>
      </div>
    );
  if (!f) return <div className="seite">{anzeige}</div>;
  const a = f.antrag;
  const name = `${f.fest.vorname ?? ""} ${f.fest.nachname ?? ""}`.trim();
  return (
    <div className="seite vorgang">
      <section className="panel">
        <p className="leise klein-text">
          <a href={adresse("/antraege")} onClick={(e) => (e.preventDefault(), navigiere("/antraege"))}>
            ← {t("vorgang.zur_liste")}
          </a>
        </p>
        <div className="kopfzeile">
          <h2>
            <span className="leise mono">#{a.nummer}</span> {name}
          </h2>
          <div className="zst-liste">
            {eilig(f.fest.beginn) && ["bei_leitung", "offen", "rueckfrage", "angenommen"].includes(a.status) && <Eilig t={t} />}
            <ZustandAntrag status={a.status} t={t} />
          </div>
        </div>
        <dl className="dl">
          <div className="dl-paar">
            <dt>{t("antrag.f_beginn")}</dt>
            <dd>{tagText(f.fest.beginn, sprache)}</dd>
          </div>
          <div className="dl-paar">
            <dt>{t("vorgang.einheit")}</dt>
            <dd>{ouPfad(f.fest.einheit ?? "")}</dd>
          </div>
          {a.zustaendig && (
            <div className="dl-paar">
              <dt>{t("vorgang.zustaendig")}</dt>
              <dd>
                {a.zustaendig_person || ouPfad(a.zustaendig)}
                {a.faellig_am && a.status === "bei_leitung" && " · " + t("vorgang.frist", tagText(a.faellig_am, sprache))}
              </dd>
            </div>
          )}
          <div className="dl-paar">
            <dt>{t("vorgang.herkunft")}</dt>
            <dd>
              {t("vorgang.herkunft_text", a.von || "–", datum(a.erstellt_am, sprache))}
              {a.eingereicht_von && " · " + t("vorgang.eingereicht_von", a.eingereicht_von)}
              {a.angenommen_von && " · " + t("vorgang.angenommen_von", a.angenommen_von)}
            </dd>
          </div>
        </dl>
        {a.antwort && a.status === "rueckfrage" && (
          <div className="rueckfrage" role="note">
            <strong>{t("vorgang.rueckfrage_der_it")}</strong>
            <p className="notiz-text">{a.antwort}</p>
          </div>
        )}
        {a.antwort && (a.status === "abgelehnt" || a.status === "zurueckgezogen") && (
          <p className="hinweis-text">
            {t("antrag.antwort")}: {a.antwort}
          </p>
        )}
        {anzeige}
      </section>
      {a.handeln ? (
        <LeitungFormular f={f} mandant={mandant} onFertig={() => ausfuehren(laden, t("vorgang.ok_eingereicht"))} />
      ) : f.it ? (
        <ITBearbeitung f={f} mandant={mandant} onNeu={laden} />
      ) : (
        <PositionenAnsicht f={f} t={t} />
      )}
      <Verlauf eintraege={f.verlauf} t={t} sprache={sprache} />
    </div>
  );
}

// --- Leitung -----------------------------------------------------------------

function LeitungFormular({ f, mandant, onFertig }: { f: Formular; mandant: string; onFertig: () => void }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const a = f.antrag;
  const angebot = useMemo(() => f.angebot ?? [], [f.angebot]);
  const vorher = useMemo(() => new Set(f.positionen.filter((p) => p.eintrag_id).map((p) => p.eintrag_id!)), [f.positionen]);
  const [gewaehlt, setGewaehlt] = useState<Set<string>>(vorher);
  const [sonder, setSonder] = useState<{ text: string; begruendung: string }[]>(
    f.positionen.filter((p) => p.herkunft === "sonderwunsch").map((p) => ({ text: p.text ?? "", begruendung: p.begruendung ?? "" })),
  );
  const [extra, setExtra] = useState({
    telefon: String(a.daten.telefon ?? ""),
    bemerkung: String(a.daten.bemerkung ?? ""),
    wie_konto: String(a.daten.wie_konto ?? ""),
  });
  const [antwort, setAntwort] = useState("");
  const [pruefen, setPruefen] = useState(false);
  const [abgabe, setAbgabe] = useState<"" | "hoeher" | "it">("");
  const [grund, setGrund] = useState("");
  const { ausfuehren, anzeige } = useMeldung(t);
  const grund_ = angebot.filter((e) => e.grundausstattung);
  const waehlbar = angebot.filter((e) => !e.grundausstattung);
  const gruppen = ARTEN.map((art) => ({ art, eintraege: waehlbar.filter((e) => (e.herkunft === "postfach" ? "postfach" : e.art) === art) })).filter(
    (g) => g.eintraege.length > 0,
  );
  const einreichen = () =>
    ausfuehren(async () => {
      const daten: Record<string, string> = {};
      for (const [k, v] of Object.entries(extra)) if (v.trim()) daten[k] = v.trim();
      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/einreichen`, {
        daten,
        positionen: [...gewaehlt],
        sonderwuensche: sonder.filter((s) => s.text.trim() || s.begruendung.trim()),
        text: antwort,
      });
      onFertig();
    });
  const festeFelder = ["vorname", "nachname", "beginn", "befristet_bis", "titel"].filter((k) => f.fest[k]);
  return (
    <form
      className="panel formular leitung-formular"
      onSubmit={(e) => {
        e.preventDefault();
        if (!pruefen) setPruefen(true);
        else einreichen();
      }}
    >
      <h2>{t("vorgang.formular_titel")}</h2>
      <p className="leise">{t("vorgang.formular_text")}</p>

      <fieldset className="fest">
        <legend>
          <svg className="schloss" aria-hidden="true" focusable="false" viewBox="0 0 16 16">
            <rect x="3" y="7" width="10" height="7" rx="1.5" />
            <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" className="strich" strokeWidth="1.5" />
          </svg>
          {t("vorgang.von_hr")}
        </legend>
        <dl className="dl">
          {festeFelder.map((k) => (
            <div className="dl-paar" key={k}>
              <dt>{t("antrag.f_" + k)}</dt>
              <dd>{k === "beginn" || k === "befristet_bis" ? tagText(f.fest[k], sprache) : f.fest[k]}</dd>
            </div>
          ))}
        </dl>
      </fieldset>

      {(grund_.length > 0 || (f.weitere_standard ?? 0) > 0) && (
        <fieldset className="haken-gruppe senkrecht">
          <legend>{t("vorgang.grundausstattung")}</legend>
          {grund_.map((e) => (
            <label className="haken-feld" key={e.id}>
              <input type="checkbox" checked disabled />
              <span>
                {e.name}
                {e.beschreibung && <small className="leise"> · {e.beschreibung}</small>}
              </span>
            </label>
          ))}
          {(f.weitere_standard ?? 0) > 0 && <p className="leise klein-text">{t("vorgang.weitere_standard", f.weitere_standard ?? 0)}</p>}
          <p className="leise klein-text">{t("vorgang.grundausstattung_text")}</p>
        </fieldset>
      )}

      {gruppen.length === 0 && <p className="hinweis-text">{t("vorgang.kein_katalog")}</p>}
      {gruppen.map((g) => (
        <fieldset className="haken-gruppe senkrecht" key={g.art}>
          <legend>{t("katalog.art_" + g.art)}</legend>
          {g.eintraege.map((e) => (
            <label className="haken-feld" key={e.id}>
              <input
                type="checkbox"
                checked={gewaehlt.has(e.id)}
                onChange={(x) => {
                  const n = new Set(gewaehlt);
                  if (x.target.checked) n.add(e.id);
                  else n.delete(e.id);
                  setGewaehlt(n);
                  setPruefen(false);
                }}
              />
              <span>
                {e.name}
                {e.beschreibung && <small className="leise"> · {e.beschreibung}</small>}
              </span>
            </label>
          ))}
        </fieldset>
      ))}

      <fieldset className="sonderwuensche">
        <legend>{t("vorgang.sonderwuensche")}</legend>
        <p className="leise klein-text">{t("vorgang.sonderwuensche_text")}</p>
        {sonder.map((s, i) => (
          <div className="raster-2 sonderwunsch" key={i}>
            <label className="feld">
              <span>{t("vorgang.sonder_was")}</span>
              <input
                value={s.text}
                maxLength={300}
                onChange={(e) => (setSonder(sonder.map((x, j) => (j === i ? { ...x, text: e.target.value } : x))), setPruefen(false))}
              />
            </label>
            <label className="feld">
              <span>{t("vorgang.sonder_warum")}</span>
              <input
                value={s.begruendung}
                maxLength={500}
                onChange={(e) => (setSonder(sonder.map((x, j) => (j === i ? { ...x, begruendung: e.target.value } : x))), setPruefen(false))}
              />
            </label>
            <button type="button" className="klein" onClick={() => (setSonder(sonder.filter((_, j) => j !== i)), setPruefen(false))}>
              {t("vorgang.sonder_weg")}
            </button>
          </div>
        ))}
        {sonder.length < 10 && (
          <button type="button" className="klein" onClick={() => setSonder([...sonder, { text: "", begruendung: "" }])}>
            {t("vorgang.sonder_dazu")}
          </button>
        )}
      </fieldset>

      <div className="raster-2">
        <label className="feld">
          <span>{t("antrag.f_telefon")}</span>
          <input value={extra.telefon} maxLength={64} onChange={(e) => setExtra({ ...extra, telefon: e.target.value })} />
        </label>
        <label className="feld">
          <span>{t("antrag.f_wie_konto")}</span>
          <input value={extra.wie_konto} maxLength={128} onChange={(e) => setExtra({ ...extra, wie_konto: e.target.value })} />
        </label>
      </div>
      <label className="feld">
        <span>{t("antrag.f_bemerkung")}</span>
        <textarea rows={3} maxLength={1000} value={extra.bemerkung} onChange={(e) => setExtra({ ...extra, bemerkung: e.target.value })} />
      </label>
      {a.status === "rueckfrage" && (
        <label className="feld">
          <span>{t("vorgang.antwort_auf_rueckfrage")} *</span>
          <textarea rows={3} required maxLength={2000} value={antwort} onChange={(e) => setAntwort(e.target.value)} />
        </label>
      )}

      {pruefen && (
        <div className="zusammenfassung" role="status">
          <h3>{t("vorgang.zusammenfassung")}</h3>
          <ul className="liste-schlicht">
            {waehlbar
              .filter((e) => gewaehlt.has(e.id))
              .map((e) => (
                <li key={e.id}>✓ {e.name}</li>
              ))}
            {sonder
              .filter((s) => s.text.trim())
              .map((s, i) => (
                <li key={"s" + i}>
                  ! {s.text} – {s.begruendung}
                </li>
              ))}
            {gewaehlt.size === 0 && sonder.every((s) => !s.text.trim()) && <li>{t("vorgang.nur_grundausstattung")}</li>}
          </ul>
        </div>
      )}
      {anzeige}
      <div className="reihe">
        <button className="knopf voll">{pruefen ? t("vorgang.einreichen") : t("vorgang.weiter_pruefen")}</button>
        {a.status === "bei_leitung" && (
          <button type="button" className="knopf" onClick={() => setAbgabe(abgabe === "hoeher" ? "" : "hoeher")}>
            {t("vorgang.abgeben_hoeher")}
          </button>
        )}
        <button type="button" className="knopf" onClick={() => setAbgabe(abgabe === "it" ? "" : "it")}>
          {t("vorgang.abgeben_it")}
        </button>
      </div>
      {abgabe && (
        <div className="stapel abgabe">
          <p className="leise">{t("vorgang.abgabe_text_" + abgabe)}</p>
          <label className="feld">
            <span>{t("vorgang.grund")} *</span>
            <input value={grund} maxLength={1000} onChange={(e) => setGrund(e.target.value)} />
          </label>
          <div className="reihe">
            <button
              type="button"
              className="knopf"
              onClick={() =>
                ausfuehren(async () => {
                  await api("POST", `/api/v1/antraege/${mandant}/${a.id}/abgeben`, { wohin: abgabe, grund });
                  navigiere("/antraege");
                })
              }
            >
              {t("vorgang.abgeben_bestaetigen")}
            </button>
          </div>
        </div>
      )}
    </form>
  );
}

// --- Nur ansehen -------------------------------------------------------------

function PositionenAnsicht({ f, t }: { f: Formular; t: T }) {
  if (f.positionen.length === 0)
    return (
      <section className="panel">
        <p className="leise">{f.antrag.status === "bei_leitung" ? t("vorgang.wartet_auf_leitung") : t("vorgang.nur_grundausstattung")}</p>
      </section>
    );
  return (
    <section className="panel">
      <h3>{t("vorgang.beantragt")}</h3>
      <ul className="liste-schlicht positionen">
        {f.positionen.map((p) => (
          <li key={p.id} className={"position e-" + p.entscheidung}>
            <PositionText p={p} t={t} />
            {p.entscheidung !== "offen" && <span className="leise"> · {t("vorgang.e_" + p.entscheidung)}</span>}
            {p.notiz && <span className="leise"> · {p.notiz}</span>}
          </li>
        ))}
      </ul>
    </section>
  );
}

function PositionText({ p, t }: { p: Position; t: T }) {
  if (p.herkunft === "sonderwunsch")
    return (
      <span>
        <strong>{t("vorgang.sonderwunsch")}:</strong> {p.text}
        {p.begruendung && <span className="leise"> – {p.begruendung}</span>}
      </span>
    );
  return (
    <span>
      <strong>{p.name}</strong> <span className="leise">({t("katalog.art_" + (p.herkunft === "postfach" ? "postfach" : (p.art ?? "sonstiges")))})</span>
    </span>
  );
}

// --- IT ----------------------------------------------------------------------

interface Gruppe {
  id: string;
  name: string;
  dn: string;
}

function ITBearbeitung({ f, mandant, onNeu }: { f: Formular; mandant: string; onNeu: () => Promise<void> }) {
  const t = useT();
  const a = f.antrag;
  const [abgleich, setAbgleich] = useState<Abgleich | null>(null);
  const [gruppen, setGruppen] = useState<Gruppe[]>([]);
  const [entsch, setEntsch] = useState<Record<string, { entscheidung: string; notiz: string; zustimmung: string; gruppe_id: string }>>(() =>
    Object.fromEntries(
      f.positionen.map((p) => [p.id, { entscheidung: p.entscheidung === "offen" ? "" : p.entscheidung, notiz: p.notiz ?? "", zustimmung: p.zustimmung ?? "", gruppe_id: p.gruppe_id ?? "" }]),
    ),
  );
  const [text, setText] = useState("");
  const [modus, setModus] = useState<"" | "rueckfrage" | "ablehnen" | "notiz" | "weiterleiten">("");
  const [anPerson, setAnPerson] = useState(false);
  const [person, setPerson] = useState<Person | null>(null);
  const [einheiten, setEinheiten] = useState<{ einheit_id: string; dn: string }[]>([]);
  const [ziel, setZiel] = useState("");
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  useEffect(() => {
    if (a.status !== "offen" && a.status !== "angenommen") return;
    api<Abgleich>("GET", `/api/v1/antraege/${mandant}/${a.id}/abgleich`)
      .then(setAbgleich)
      .catch(() => setAbgleich(null));
    if (a.status === "offen" && f.positionen.some((p) => p.herkunft === "sonderwunsch"))
      api<{ gruppen: Gruppe[] }>("GET", `/api/v1/ad/${mandant}/gruppen`)
        .then((r) => setGruppen(r.gruppen))
        .catch(() => setGruppen([]));
  }, [mandant, a.id, a.status, f.positionen]);
  useEffect(() => {
    if (modus !== "weiterleiten") return;
    api<{ einheiten: { einheit_id: string; dn: string }[] }>("GET", `/api/v1/mitteilungen/${mandant}/einheiten`)
      .then((r) => setEinheiten(r.einheiten))
      .catch(() => setEinheiten([]));
  }, [modus, mandant]);
  const zeichenVon = (id: string) => abgleich?.zeilen.find((z) => (z as { position_id?: string }).position_id === id);
  const bloecke: { zeichen: "=" | "+" | "!"; titel: string; pos: Position[] }[] = [
    { zeichen: "!", titel: t("vorgang.block_achtung"), pos: [] },
    { zeichen: "+", titel: t("vorgang.block_plus"), pos: [] },
    { zeichen: "=", titel: t("vorgang.block_gleich"), pos: [] },
  ];
  for (const p of f.positionen) {
    const z = zeichenVon(p.id)?.zeichen ?? (p.herkunft === "sonderwunsch" ? "!" : "+");
    bloecke.find((b) => b.zeichen === z)!.pos.push(p);
  }
  const offen = a.status === "offen";
  const annehmen = () =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/annehmen`, {
        positionen: f.positionen.map((p) => ({ id: p.id, ...entsch[p.id] })),
        antwort: text,
      });
      setText("");
      await onNeu();
    }, t("vorgang.ok_angenommen"));
  const mitText = (pfad: string, ok: string, body: Record<string, string>) =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/${pfad}`, body);
      setText("");
      setModus("");
      await onNeu();
    }, ok);
  return (
    <section className="panel it-bearbeitung">
      <h3>{t("vorgang.it_titel")}</h3>
      {a.status === "bei_leitung" && <p className="leise">{t("vorgang.wartet_auf_leitung")}</p>}
      {f.positionen.length === 0 && a.status !== "bei_leitung" && <p className="leise">{t("vorgang.nur_grundausstattung")}</p>}
      {bloecke
        .filter((b) => b.pos.length > 0)
        .map((b) => (
          <div className={"block z-" + (b.zeichen === "=" ? "gleich" : b.zeichen === "+" ? "plus" : "achtung")} key={b.zeichen}>
            <h4>
              <span className="abgleich-zeichen" aria-hidden="true">
                {b.zeichen}
              </span>
              {b.titel}
            </h4>
            <ul className="liste-schlicht positionen">
              {b.pos.map((p) => {
                const z = zeichenVon(p.id);
                const e = entsch[p.id] ?? { entscheidung: "", notiz: "", zustimmung: "", gruppe_id: "" };
                const setze = (x: Partial<typeof e>) => setEntsch({ ...entsch, [p.id]: { ...e, ...x } });
                return (
                  <li key={p.id} className="position">
                    <PositionText p={p} t={t} />
                    {z?.hinweis && z.hinweis !== "sonderwunsch" && <span className="leise"> · {t("vorgang.hinweis_" + z.hinweis)}</span>}
                    {offen ? (
                      <div className="entscheidung">
                        <fieldset className="haken-gruppe">
                          <legend className="unsichtbar">{t("vorgang.entscheidung")}</legend>
                          {(["angenommen", "gestrichen"] as const).map((w) => (
                            <label className="haken-feld" key={w}>
                              <input type="radio" name={"e-" + p.id} checked={e.entscheidung === w} onChange={() => setze({ entscheidung: w })} />
                              <span>{t("vorgang.e_" + w)}</span>
                            </label>
                          ))}
                        </fieldset>
                        {p.herkunft === "sonderwunsch" && e.entscheidung === "angenommen" && (
                          <div className="raster-2">
                            <label className="feld">
                              <span>{t("vorgang.gruppe_waehlen")}</span>
                              <select value={e.gruppe_id} onChange={(x) => setze({ gruppe_id: x.target.value })}>
                                <option value="">{t("vorgang.ohne_gruppe")}</option>
                                {gruppen.map((g) => (
                                  <option key={g.id} value={g.id}>
                                    {g.name}
                                  </option>
                                ))}
                              </select>
                            </label>
                            <label className="feld">
                              <span>{t("vorgang.zustimmung")} *</span>
                              <input value={e.zustimmung} maxLength={300} onChange={(x) => setze({ zustimmung: x.target.value })} />
                            </label>
                          </div>
                        )}
                        {e.entscheidung === "gestrichen" && (
                          <label className="feld">
                            <span>{t("vorgang.notiz_streichen")} *</span>
                            <input value={e.notiz} maxLength={500} onChange={(x) => setze({ notiz: x.target.value })} />
                          </label>
                        )}
                      </div>
                    ) : (
                      p.entscheidung !== "offen" && (
                        <span className="leise">
                          {" "}
                          · {t("vorgang.e_" + p.entscheidung)}
                          {p.notiz && " – " + p.notiz}
                          {p.zustimmung && " – " + t("vorgang.zustimmung") + ": " + p.zustimmung}
                        </span>
                      )
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      {modus && (
        <div className="stapel">
          {modus === "weiterleiten" && (
            <fieldset className="wahl-gruppe">
              <legend>{t("person.wohin")}</legend>
              <label className="haken-feld">
                <input type="radio" name="weiter-art" checked={!anPerson} onChange={() => setAnPerson(false)} />
                <span>{t("person.art_einheit")}</span>
              </label>
              <label className="haken-feld">
                <input type="radio" name="weiter-art" checked={anPerson} onChange={() => setAnPerson(true)} />
                <span>{t("person.art_person")}</span>
              </label>
            </fieldset>
          )}
          {modus === "weiterleiten" && !anPerson && (
            <label className="feld">
              <span>{t("vorgang.weiterleiten_an")}</span>
              <select value={ziel} onChange={(e) => setZiel(e.target.value)}>
                <option value="">–</option>
                {einheiten.map((u) => (
                  <option key={u.einheit_id} value={u.einheit_id}>
                    {ouPfad(u.dn)}
                  </option>
                ))}
              </select>
            </label>
          )}
          {modus === "weiterleiten" && anPerson && <PersonWahl mandant={mandant} wahl={person} onWahl={setPerson} />}
          <label className="feld">
            <span>{t("vorgang.text_" + modus)} *</span>
            <textarea rows={3} maxLength={modus === "notiz" ? 2000 : 1000} value={text} onChange={(e) => setText(e.target.value)} />
          </label>
          <div className="reihe">
            {modus === "rueckfrage" && (
              <button type="button" className="knopf voll" onClick={() => mitText("rueckfrage", t("vorgang.ok_rueckfrage"), { text })}>
                {t("vorgang.rueckfrage_senden")}
              </button>
            )}
            {modus === "notiz" && (
              <button type="button" className="knopf voll" onClick={() => mitText("notiz", t("vorgang.ok_notiz"), { text })}>
                {t("vorgang.notiz_speichern")}
              </button>
            )}
            {modus === "weiterleiten" && (
              <button
                type="button"
                className="knopf voll"
                disabled={anPerson ? !person : !ziel}
                onClick={() =>
                  mitText("weiterleiten", anPerson ? t("person.ok") : t("vorgang.ok_weitergeleitet"), anPerson ? { person_id: person?.id ?? "", grund: text } : { einheit_id: ziel, grund: text })
                }
              >
                {t("vorgang.weiterleiten")}
              </button>
            )}
            {modus === "ablehnen" && (
              <button
                type="button"
                className="knopf gefahr"
                onClick={() =>
                  fragen(t("vorgang.frage_ablehnen"), t("antrag.ablehnen"), () =>
                    ausfuehren(async () => {
                      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/entscheiden`, { status: "abgelehnt", antwort: text });
                      setModus("");
                      await onNeu();
                    }, t("antrag.ok_abgelehnt")),
                  )
                }
              >
                {t("antrag.ablehnen")}
              </button>
            )}
            <button type="button" className="knopf" onClick={() => setModus("")}>
              {t("vorgang.abbrechen")}
            </button>
          </div>
        </div>
      )}
      {offen && !modus && (
        <label className="feld">
          <span>{t("vorgang.antwort_an_leitung")}</span>
          <input value={text} maxLength={1000} onChange={(e) => setText(e.target.value)} />
        </label>
      )}
      {anzeige}
      <div className="reihe">
        {offen && (
          <button type="button" className="knopf voll" onClick={annehmen}>
            {t("vorgang.annehmen")}
          </button>
        )}
        {a.status === "angenommen" && (
          <button type="button" className="knopf voll" onClick={() => navigiere("/eintritt?antrag=" + a.id)}>
            {t("antrag.konto_anlegen")}
          </button>
        )}
        {offen && (
          <button type="button" className="knopf" onClick={() => setModus("rueckfrage")}>
            {t("vorgang.rueckfrage")}
          </button>
        )}
        {a.status === "bei_leitung" && (
          <button type="button" className="knopf" onClick={() => setModus("weiterleiten")}>
            {t("vorgang.weiterleiten")}
          </button>
        )}
        {["bei_leitung", "offen", "rueckfrage", "angenommen"].includes(a.status) && (
          <button type="button" className="knopf" onClick={() => setModus("notiz")}>
            {t("vorgang.notiz")}
          </button>
        )}
        {(offen || a.status === "angenommen") && (
          <button type="button" className="knopf gefahr" onClick={() => setModus("ablehnen")}>
            {t("antrag.ablehnen")}
          </button>
        )}
      </div>
      {element}
    </section>
  );
}

// --- Verlauf -----------------------------------------------------------------

function Verlauf({ eintraege, t, sprache }: { eintraege: VerlaufEintrag[]; t: T; sprache: string }) {
  if (eintraege.length === 0) return null;
  return (
    <section className="panel">
      <h3>{t("vorgang.verlauf")}</h3>
      <ol className="verlauf">
        {eintraege.map((v, i) => (
          <li key={i} className={v.sichtbar === "it" ? "intern" : undefined}>
            <span className="leise klein-text">{datum(v.am, sprache)}</span>{" "}
            <strong>{t("verlauf.art_" + v.art)}</strong>
            {v.von && <span className="leise"> · {v.von}</span>}
            {v.sichtbar === "it" && <span className="leise"> · {t("vorgang.nur_it")}</span>}
            {v.text && <p className="notiz-text">{v.art === "zugeordnet" || v.art === "eskaliert" ? ouPfad(v.text) : v.text}</p>}
          </li>
        ))}
      </ol>
    </section>
  );
}
