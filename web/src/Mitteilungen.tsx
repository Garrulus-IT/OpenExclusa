// SPDX-License-Identifier: AGPL-3.0-only

// Eintrittsmeldungen: HR erfasst, OpenExclusa ordnet über
// die Struktur der Leitung zu. Die IT sieht den Stapel „Zu klären“ (mit
// Grund und den passenden Aktionen), erfasst im Auftrag, pflegt den Katalog
// wählbarer Berechtigungen je Einheit und die Einstellungen.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { navigiere } from "./App";
import { adresse } from "./basis";
import { Import, Kennungen, PersonWahl, TextEinfuegen, type Person } from "./Import";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { ouPfad } from "./Verzeichnis";
import { Eilig, eilig, tagText, ZustandAntrag, ZustandMitteilung } from "./Vorgang";

interface Mitteilung {
  id: string;
  nummer: number;
  quelle: string;
  quelle_vermerk?: string;
  status: "zu_klaeren" | "zugeordnet" | "verworfen" | "storniert";
  daten: Record<string, string>;
  einheit_id?: string;
  einheit_dn: string;
  klaerung?: string;
  klaerung_text?: string;
  dublette_von?: string;
  erstellt_am: string;
  von: string;
  antrag_id?: string;
  antrag_nummer?: number;
  vorgang?: string;
  zustaendig?: string;
  anonymisiert?: boolean;
}

interface Einheit {
  einheit_id: string;
  dn: string;
}

const FELDER = ["vorname", "nachname", "beginn", "befristet_bis", "titel", "personalnummer"] as const;

function name(m: Mitteilung): string {
  return `${m.daten.vorname ?? ""} ${m.daten.nachname ?? ""}`.trim() || "–";
}

export function Mitteilungen({ mandant, rolle }: { mandant: string; rolle: string }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const it = rolle === "admin" || rolle === "verwalter";
  const [liste, setListe] = useState<Mitteilung[] | null>(null);
  const [filter, setFilter] = useState(it ? "zu_klaeren" : "");
  const [einheiten, setEinheiten] = useState<Einheit[]>([]);
  const [bearbeiten, setBearbeiten] = useState<Mitteilung | null>(null);
  const [erfassen, setErfassen] = useState(!it);
  const [importieren, setImportieren] = useState(false);
  const { ausfuehren, anzeige } = useMeldung(t);
  const laden = useCallback(async () => {
    const [l, e] = await Promise.all([
      api<{ mitteilungen: Mitteilung[] }>("GET", `/api/v1/mitteilungen/${mandant}${filter ? "?status=" + filter : ""}`),
      api<{ einheiten: Einheit[] }>("GET", `/api/v1/mitteilungen/${mandant}/einheiten`),
    ]);
    setListe(l.mitteilungen);
    setEinheiten(e.einheiten);
  }, [mandant, filter]);
  useEffect(() => {
    ausfuehren(laden);
  }, [ausfuehren, laden]);
  const fokus = new URLSearchParams(window.location.search).get("id") ?? window.location.pathname.split("/mitteilungen/")[1] ?? "";
  return (
    <div className="seite">
      <section className="panel">
        <div className="kopfzeile">
          <h2>{t("mitt.titel")}</h2>
          <div className="reihe">
            <select aria-label={t("antrag.filter")} value={filter} onChange={(e) => setFilter(e.target.value)}>
              {it && <option value="zu_klaeren">{t("mitt.status_zu_klaeren")}</option>}
              <option value="">{t("antrag.alle")}</option>
              {!it && <option value="zu_klaeren">{t("mitt.status_zu_klaeren")}</option>}
              <option value="zugeordnet">{t("mitt.status_zugeordnet")}</option>
              <option value="storniert">{t("mitt.status_storniert")}</option>
              <option value="verworfen">{t("mitt.status_verworfen")}</option>
            </select>
            <button
              type="button"
              className={"klein" + (erfassen ? " voll" : "")}
              aria-pressed={erfassen}
              onClick={() => (setErfassen(!erfassen), setBearbeiten(null), setImportieren(false))}
            >
              {t("mitt.neu")}
            </button>
            <button
              type="button"
              className={"klein" + (importieren ? " voll" : "")}
              aria-pressed={importieren}
              onClick={() => (setImportieren(!importieren), setErfassen(false), setBearbeiten(null))}
            >
              {t("import.knopf")}
            </button>
          </div>
        </div>
        <p className="leise">{it ? t("mitt.text_it") : t("mitt.text_personal")}</p>
        {anzeige}
      </section>
      {importieren && <Import mandant={mandant} onFertig={() => ausfuehren(laden)} />}
      {(erfassen || bearbeiten) && (
        <Maske
          key={bearbeiten?.id ?? "neu"}
          mandant={mandant}
          it={it}
          einheiten={einheiten}
          vorher={bearbeiten}
          onFertig={(text) => {
            setErfassen(!it);
            setBearbeiten(null);
            ausfuehren(laden, text);
          }}
        />
      )}
      {liste && liste.length === 0 && (
        <section className="panel leer">
          <p>{filter === "zu_klaeren" ? t("mitt.leer_klaeren") : t("mitt.leer")}</p>
        </section>
      )}
      {liste?.map((m) => (
        <Karte
          key={m.id}
          m={m}
          it={it}
          mandant={mandant}
          einheiten={einheiten}
          offen={fokus === m.id}
          sprache={sprache}
          onNeu={() => ausfuehren(laden)}
          onBerichtigen={() => (setBearbeiten(m), setErfassen(false), window.scrollTo({ top: 0, behavior: "smooth" }))}
        />
      ))}
      {rolle === "admin" && <Einstellungen mandant={mandant} />}
      {it && <Kennungen mandant={mandant} einheiten={einheiten} />}
      {rolle === "admin" && <Katalog mandant={mandant} einheiten={einheiten} />}
    </div>
  );
}

// --- Maske -------------------------------------------------------------------

function Maske({
  mandant,
  it,
  einheiten,
  vorher,
  onFertig,
}: {
  mandant: string;
  it: boolean;
  einheiten: Einheit[];
  vorher: Mitteilung | null;
  onFertig: (text: string) => void;
}) {
  const t = useT();
  const [d, setD] = useState<Record<string, string>>(vorher ? { ...vorher.daten } : {});
  const [einheit, setEinheit] = useState(vorher?.einheit_id ?? "");
  const [vermerk, setVermerk] = useState("");
  const [grund, setGrund] = useState("");
  const { ausfuehren, anzeige } = useMeldung(t);
  return (
    <form
      className="panel formular"
      onSubmit={(e) => {
        e.preventDefault();
        const daten: Record<string, string> = {};
        for (const [k, v] of Object.entries(d)) if (v.trim()) daten[k] = v.trim();
        if (einheit) delete daten.einheit_text;
        ausfuehren(async () => {
          if (vorher) {
            await api("PUT", `/api/v1/mitteilungen/${mandant}/${vorher.id}`, { daten, grund });
            onFertig(t("mitt.ok_berichtigt"));
            return;
          }
          const r = await api<{ status: string; nummer: number }>("POST", `/api/v1/mitteilungen/${mandant}`, {
            daten,
            einheit_id: einheit,
            quelle_vermerk: vermerk,
          });
          setD({});
          setEinheit("");
          onFertig(r.status === "zugeordnet" ? t("mitt.ok_zugeordnet", r.nummer) : t("mitt.ok_zu_klaeren", r.nummer));
        });
      }}
    >
      <h2>{vorher ? t("mitt.berichtigen_titel", vorher.nummer) : t("mitt.neu")}</h2>
      <p className="leise">{t("mitt.maske_text")}</p>
      {!vorher && (
        <TextEinfuegen
          onDaten={(neu) => {
            const { einheit_text, ...rest } = neu;
            setD({ ...d, ...rest, ...(einheit_text && !einheit ? { einheit_text } : {}) });
          }}
        />
      )}
      <div className="raster-2">
        {FELDER.map((k) => (
          <label className="feld" key={k}>
            <span>
              {t("mitt.f_" + k)}
              {(k === "vorname" || k === "nachname" || k === "beginn") && " *"}
            </span>
            <input
              type={k === "beginn" || k === "befristet_bis" ? "date" : "text"}
              required={k === "vorname" || k === "nachname" || k === "beginn"}
              maxLength={k === "titel" ? 128 : k === "personalnummer" ? 32 : 64}
              autoComplete="off"
              value={d[k] ?? ""}
              onChange={(e) => setD({ ...d, [k]: e.target.value })}
            />
          </label>
        ))}
        {!vorher && (
          <label className="feld">
            <span>{t("mitt.f_einheit")}</span>
            <select value={einheit} onChange={(e) => setEinheit(e.target.value)}>
              <option value="">{t("mitt.einheit_fehlt")}</option>
              {einheiten.map((u) => (
                <option key={u.einheit_id} value={u.einheit_id}>
                  {ouPfad(u.dn)}
                </option>
              ))}
            </select>
          </label>
        )}
        {!vorher && !einheit && (
          <label className="feld">
            <span>{t("mitt.f_einheit_text")}</span>
            <input value={d.einheit_text ?? ""} maxLength={200} onChange={(e) => setD({ ...d, einheit_text: e.target.value })} />
          </label>
        )}
      </div>
      <label className="feld">
        <span>{t("mitt.f_hinweis")}</span>
        <textarea rows={2} maxLength={500} value={d.hinweis ?? ""} onChange={(e) => setD({ ...d, hinweis: e.target.value })} />
      </label>
      {it && !vorher && (
        <label className="feld">
          <span>{t("mitt.f_vermerk")}</span>
          <input value={vermerk} maxLength={200} placeholder={t("mitt.vermerk_bsp")} onChange={(e) => setVermerk(e.target.value)} />
        </label>
      )}
      {it && vorher && (
        <label className="feld">
          <span>{t("vorgang.grund")} *</span>
          <input value={grund} required maxLength={1000} onChange={(e) => setGrund(e.target.value)} />
        </label>
      )}
      {anzeige}
      <div className="reihe">
        <button className="knopf voll">{vorher ? t("mitt.speichern") : t("mitt.erfassen")}</button>
        {vorher && (
          <button type="button" className="knopf" onClick={() => onFertig("")}>
            {t("vorgang.abbrechen")}
          </button>
        )}
      </div>
    </form>
  );
}

// --- Karte -------------------------------------------------------------------

function Karte({
  m,
  it,
  mandant,
  einheiten,
  offen,
  sprache,
  onNeu,
  onBerichtigen,
}: {
  m: Mitteilung;
  it: boolean;
  mandant: string;
  einheiten: Einheit[];
  offen: boolean;
  sprache: string;
  onNeu: () => void;
  onBerichtigen: () => void;
}) {
  const t = useT();
  const [modus, setModus] = useState<"" | "zuordnen" | "verwerfen" | "stornieren" | "person">("");
  const [person, setPerson] = useState<Person | null>(null);
  const [einheit, setEinheit] = useState(m.einheit_id ?? "");
  const [grund, setGrund] = useState("");
  const [dublette, setDublette] = useState<Mitteilung | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  useEffect(() => {
    if (!it || m.klaerung !== "dublette" || !m.dublette_von) return;
    api<{ dublette?: Mitteilung }>("GET", `/api/v1/mitteilungen/${mandant}/${m.id}`)
      .then((r) => setDublette(r.dublette ?? null))
      .catch(() => setDublette(null));
  }, [it, m.klaerung, m.dublette_von, mandant, m.id]);
  const laufend = m.status === "zu_klaeren" || (m.status === "zugeordnet" && m.vorgang !== "erledigt" && m.vorgang !== "abgelehnt");
  const ziel = (pfad: string, body: Record<string, string>, ok: string) =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/mitteilungen/${mandant}/${m.id}/${pfad}`, body);
      setModus("");
      onNeu();
    }, ok);
  return (
    <section className={"panel mitteilung" + (offen ? " hervor" : "")} id={"m-" + m.id}>
      <div className="kopfzeile">
        <h3>
          <span className="leise mono">#{m.nummer}</span> {m.anonymisiert ? t("mitt.anonymisiert") : name(m)}
        </h3>
        <div className="zst-liste">
          {eilig(m.daten.beginn) && laufend && <Eilig t={t} />}
          <ZustandMitteilung status={m.status} t={t} />
          {m.vorgang && <ZustandAntrag status={m.vorgang} t={t} />}
        </div>
      </div>
      <p className="leise klein-text">
        {t("mitt.erfasst", m.von || t("mitt.hr"), datum(m.erstellt_am, sprache))}
        {m.quelle_vermerk && " · " + m.quelle_vermerk}
      </p>
      <dl className="dl">
        {m.daten.beginn && (
          <div className="dl-paar">
            <dt>{t("mitt.f_beginn")}</dt>
            <dd>{tagText(m.daten.beginn, sprache)}</dd>
          </div>
        )}
        {m.daten.befristet_bis && (
          <div className="dl-paar">
            <dt>{t("mitt.f_befristet_bis")}</dt>
            <dd>{tagText(m.daten.befristet_bis, sprache)}</dd>
          </div>
        )}
        <div className="dl-paar">
          <dt>{t("mitt.f_einheit")}</dt>
          <dd>{m.einheit_dn ? ouPfad(m.einheit_dn) : m.daten.einheit_text ? t("mitt.nur_text", m.daten.einheit_text) : "–"}</dd>
        </div>
        {m.daten.titel && (
          <div className="dl-paar">
            <dt>{t("mitt.f_titel")}</dt>
            <dd>{m.daten.titel}</dd>
          </div>
        )}
        {m.daten.personalnummer && (
          <div className="dl-paar">
            <dt>{t("mitt.f_personalnummer")}</dt>
            <dd className="mono">{m.daten.personalnummer}</dd>
          </div>
        )}
        {m.zustaendig && m.vorgang && (
          <div className="dl-paar">
            <dt>{t("vorgang.zustaendig")}</dt>
            <dd>{ouPfad(m.zustaendig)}</dd>
          </div>
        )}
        {m.daten.hinweis && (
          <div className="dl-paar">
            <dt>{t("mitt.f_hinweis")}</dt>
            <dd className="notiz-text">{m.daten.hinweis}</dd>
          </div>
        )}
      </dl>
      {m.status === "zu_klaeren" && m.klaerung && (
        <p className="hinweis-text">
          <strong>{t("mitt.klaerung_" + m.klaerung)}</strong>
          {m.klaerung_text && " – " + m.klaerung_text}
        </p>
      )}
      {dublette && (
        <div className="dublette">
          <p className="leise">{t("mitt.dublette_vergleich", dublette.nummer)}</p>
          <div className="raster-2">
            {[m, dublette].map((x) => (
              <dl className="dl" key={x.id}>
                <div className="dl-paar">
                  <dt>#{x.nummer}</dt>
                  <dd>{name(x)}</dd>
                </div>
                <div className="dl-paar">
                  <dt>{t("mitt.f_beginn")}</dt>
                  <dd>{tagText(x.daten.beginn, sprache)}</dd>
                </div>
                <div className="dl-paar">
                  <dt>{t("mitt.f_personalnummer")}</dt>
                  <dd className="mono">{x.daten.personalnummer || "–"}</dd>
                </div>
                <div className="dl-paar">
                  <dt>{t("mitt.f_einheit")}</dt>
                  <dd>{x.einheit_dn ? ouPfad(x.einheit_dn) : "–"}</dd>
                </div>
              </dl>
            ))}
          </div>
        </div>
      )}
      {modus && (
        <div className="stapel">
          {modus === "zuordnen" && (
            <label className="feld">
              <span>{t("mitt.f_einheit")}</span>
              <select value={einheit} onChange={(e) => setEinheit(e.target.value)}>
                <option value="">{t("mitt.einheit_wie_gemeldet")}</option>
                {einheiten.map((u) => (
                  <option key={u.einheit_id} value={u.einheit_id}>
                    {ouPfad(u.dn)}
                  </option>
                ))}
              </select>
            </label>
          )}
          {modus === "person" && <PersonWahl mandant={mandant} wahl={person} onWahl={setPerson} />}
          {modus !== "zuordnen" && (
            <label className="feld">
              <span>{t("vorgang.grund")} *</span>
              <input value={grund} maxLength={1000} onChange={(e) => setGrund(e.target.value)} />
            </label>
          )}
          <div className="reihe">
            {modus === "zuordnen" && (
              <button type="button" className="knopf voll" onClick={() => ziel("zuordnen", { einheit_id: einheit }, t("mitt.ok_zuordnen"))}>
                {m.klaerung === "dublette" ? t("mitt.andere_person") : t("mitt.zuordnen")}
              </button>
            )}
            {modus === "person" && (
              <button
                type="button"
                className="knopf voll"
                disabled={!person || grund.trim().length < 3}
                onClick={() => ziel("an-person", { person_id: person?.id ?? "", grund }, t("person.ok"))}
              >
                {t("person.weiterleiten")}
              </button>
            )}
            {modus === "verwerfen" && (
              <button type="button" className="knopf gefahr" onClick={() => ziel("verwerfen", { grund }, t("mitt.ok_verworfen"))}>
                {m.klaerung === "dublette" ? t("mitt.dieselbe_person") : t("mitt.verwerfen")}
              </button>
            )}
            {modus === "stornieren" && (
              <button
                type="button"
                className="knopf gefahr"
                onClick={() => fragen(t("mitt.frage_storno", name(m)), t("mitt.stornieren"), () => ziel("stornieren", { grund }, t("mitt.ok_storniert")))}
              >
                {t("mitt.stornieren")}
              </button>
            )}
            <button type="button" className="knopf" onClick={() => setModus("")}>
              {t("vorgang.abbrechen")}
            </button>
          </div>
        </div>
      )}
      {anzeige}
      {!modus && (
        <div className="reihe">
          {it && m.antrag_id && (
            <a
              className="knopf"
              href={adresse("/antraege/" + m.antrag_id)}
              onClick={(e) => (e.preventDefault(), navigiere("/antraege/" + m.antrag_id))}
            >
              {t("mitt.zum_vorgang", m.antrag_nummer ?? "")}
            </a>
          )}
          {it && m.status === "zu_klaeren" && (
            <>
              <button type="button" className="knopf voll" onClick={() => setModus("zuordnen")}>
                {m.klaerung === "dublette" ? t("mitt.andere_person") : m.klaerung === "pruefung" ? t("mitt.freigeben") : t("mitt.zuordnen")}
              </button>
              {m.klaerung === "keine_leitung" && m.einheit_dn && (
                <button type="button" className="knopf" onClick={() => (setPerson(null), setModus("person"))}>
                  {t("person.an_person")}
                </button>
              )}
              <button type="button" className="knopf" onClick={() => setModus("verwerfen")}>
                {m.klaerung === "dublette" ? t("mitt.dieselbe_person") : t("mitt.verwerfen")}
              </button>
            </>
          )}
          {laufend && (!m.vorgang || m.vorgang === "bei_leitung" || it) && (
            <button type="button" className="knopf" onClick={onBerichtigen}>
              {t("mitt.berichtigen")}
            </button>
          )}
          {laufend && (
            <button type="button" className="knopf" onClick={() => setModus("stornieren")}>
              {t("mitt.stornieren")}
            </button>
          )}
        </div>
      )}
      {element}
    </section>
  );
}

// --- Einstellungen (Admin) ---------------------------------------------------

interface Einst {
  pruefung_durch_it: boolean;
  eintritt_ohne_mitteilung: boolean;
  frist_tage: number;
  vorlauf_tage: number;
  erinnerung_tage: number;
  eskalation: boolean;
  frist_mitteilung_tage: number;
  frist_verworfen_tage: number;
  frist_antrag_monate: number;
}

const ZAHLEN: [keyof Einst, number, number][] = [
  ["frist_tage", 1, 30],
  ["vorlauf_tage", 0, 60],
  ["erinnerung_tage", 1, 14],
  ["frist_mitteilung_tage", 7, 730],
  ["frist_verworfen_tage", 1, 365],
  ["frist_antrag_monate", 1, 120],
];

function Einstellungen({ mandant }: { mandant: string }) {
  const t = useT();
  const [e, setE] = useState<Einst | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  useEffect(() => {
    ausfuehren(async () => setE((await api<{ einstellungen: Einst }>("GET", `/api/v1/mitteilungen/${mandant}/einstellungen`)).einstellungen));
  }, [ausfuehren, mandant]);
  if (!e) return null;
  return (
    <details className="panel einklappbar">
      <summary>
        <h2>{t("mitt.einst_titel")}</h2>
      </summary>
      <ol className="anleitung">
        <li>{t("mitt.anleitung_1")}</li>
        <li>{t("mitt.anleitung_2")}</li>
        <li>{t("mitt.anleitung_3")}</li>
      </ol>
      <form
        className="formular"
        onSubmit={(x) => {
          x.preventDefault();
          ausfuehren(() => api("PUT", `/api/v1/mitteilungen/${mandant}/einstellungen`, e), t("verw.gespeichert"));
        }}
      >
        {(["pruefung_durch_it", "eintritt_ohne_mitteilung", "eskalation"] as const).map((k) => (
          <label className="haken-feld" key={k}>
            <input type="checkbox" checked={e[k]} onChange={(x) => setE({ ...e, [k]: x.target.checked })} />
            <span>{t("mitt.einst_" + k)}</span>
          </label>
        ))}
        <div className="raster-2">
          {ZAHLEN.map(([k, min, max]) => (
            <label className="feld" key={k}>
              <span>{t("mitt.einst_" + k)}</span>
              <input type="number" min={min} max={max} value={Number(e[k])} onChange={(x) => setE({ ...e, [k]: Number(x.target.value) })} />
            </label>
          ))}
        </div>
        {anzeige}
        <div className="reihe">
          <button className="knopf voll">{t("verw.speichern")}</button>
        </div>
      </form>
    </details>
  );
}

// --- Katalog (Admin) ---------------------------------------------------------

interface KEintrag {
  id: string;
  art: string;
  name: string;
  beschreibung: string;
  gruppe_id: string;
  gruppe_dn: string;
  einheit_id: string;
  einheit_dn: string;
  aktiv: boolean;
}

interface Postfach {
  id: string;
  name: string;
  adresse: string;
  einheit_dn: string;
}

function Katalog({ mandant, einheiten }: { mandant: string; einheiten: Einheit[] }) {
  const t = useT();
  const [liste, setListe] = useState<KEintrag[]>([]);
  const [postfaecher, setPostfaecher] = useState<Postfach[]>([]);
  const [gruppen, setGruppen] = useState<{ id: string; name: string }[]>([]);
  const [neu, setNeu] = useState({ art: "laufwerk", name: "", beschreibung: "", gruppe_id: "", einheit_id: "" });
  const { ausfuehren, anzeige } = useMeldung(t);
  const laden = useCallback(async () => {
    const [k, p] = await Promise.all([
      api<{ katalog: KEintrag[] }>("GET", `/api/v1/ad/${mandant}/katalog`),
      api<{ postfaecher: Postfach[] }>("GET", `/api/v1/ad/${mandant}/postfaecher`).catch(() => ({ postfaecher: [] })),
    ]);
    setListe(k.katalog);
    setPostfaecher(p.postfaecher);
  }, [mandant]);
  useEffect(() => {
    ausfuehren(laden);
    api<{ gruppen: { id: string; name: string }[] }>("GET", `/api/v1/ad/${mandant}/gruppen`)
      .then((r) => setGruppen(r.gruppen))
      .catch(() => setGruppen([]));
  }, [ausfuehren, laden, mandant]);
  const nachEinheit = new Map<string, KEintrag[]>();
  for (const k of liste) nachEinheit.set(k.einheit_dn, [...(nachEinheit.get(k.einheit_dn) ?? []), k]);
  return (
    <details className="panel einklappbar">
      <summary>
        <h2>{t("katalog.titel")}</h2>
      </summary>
      <p className="leise">{t("katalog.text")}</p>
      {[...nachEinheit.entries()].map(([dn, eintraege]) => (
        <div key={dn} className="katalog-einheit">
          <h4>{ouPfad(dn)}</h4>
          <ul className="liste-schlicht">
            {eintraege.map((k) => (
              <li key={k.id} className="reihe zwischen">
                <span>
                  <strong>{k.name}</strong> <span className="leise">({t("katalog.art_" + k.art)})</span>
                  {k.beschreibung && <span className="leise"> · {k.beschreibung}</span>}
                  {!k.aktiv && <span className="leise"> · {t("katalog.inaktiv")}</span>}
                </span>
                <span className="reihe">
                  <button
                    type="button"
                    className="klein"
                    onClick={() => ausfuehren(async () => (await api("PUT", `/api/v1/ad/${mandant}/katalog/${k.id}`, { ...k, aktiv: !k.aktiv }), await laden()))}
                  >
                    {k.aktiv ? t("katalog.deaktivieren") : t("katalog.aktivieren")}
                  </button>
                  <button type="button" className="klein" onClick={() => ausfuehren(async () => (await api("DELETE", `/api/v1/ad/${mandant}/katalog/${k.id}`), await laden()))}>
                    {t("katalog.entfernen")}
                  </button>
                </span>
              </li>
            ))}
          </ul>
        </div>
      ))}
      <form
        className="formular"
        onSubmit={(e) => {
          e.preventDefault();
          ausfuehren(async () => {
            await api("POST", `/api/v1/ad/${mandant}/katalog`, neu);
            setNeu({ ...neu, name: "", beschreibung: "", gruppe_id: "" });
            await laden();
          }, t("katalog.ok_angelegt"));
        }}
      >
        <h3>{t("katalog.neu")}</h3>
        <div className="raster-2">
          <label className="feld">
            <span>{t("katalog.einheit")} *</span>
            <select required value={neu.einheit_id} onChange={(e) => setNeu({ ...neu, einheit_id: e.target.value })}>
              <option value="">–</option>
              {einheiten.map((u) => (
                <option key={u.einheit_id} value={u.einheit_id}>
                  {ouPfad(u.dn)}
                </option>
              ))}
            </select>
          </label>
          <label className="feld">
            <span>{t("katalog.art")}</span>
            <select value={neu.art} onChange={(e) => setNeu({ ...neu, art: e.target.value })}>
              {["laufwerk", "programm", "verteiler", "sonstiges"].map((a) => (
                <option key={a} value={a}>
                  {t("katalog.art_" + a)}
                </option>
              ))}
            </select>
          </label>
          <label className="feld">
            <span>{t("katalog.name")} *</span>
            <input required maxLength={100} value={neu.name} onChange={(e) => setNeu({ ...neu, name: e.target.value })} />
          </label>
          <label className="feld">
            <span>{t("katalog.gruppe")} *</span>
            <select required value={neu.gruppe_id} onChange={(e) => setNeu({ ...neu, gruppe_id: e.target.value })}>
              <option value="">–</option>
              {gruppen.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>
        </div>
        <label className="feld">
          <span>{t("katalog.beschreibung")}</span>
          <input maxLength={300} value={neu.beschreibung} onChange={(e) => setNeu({ ...neu, beschreibung: e.target.value })} />
        </label>
        {anzeige}
        <div className="reihe">
          <button className="knopf voll">{t("katalog.anlegen")}</button>
        </div>
      </form>
      {postfaecher.length > 0 && (
        <div className="stapel">
          <h3>{t("katalog.postfaecher")}</h3>
          <p className="leise">{t("katalog.postfaecher_text")}</p>
          {postfaecher.map((p) => (
            <label className="feld" key={p.id}>
              <span>
                {p.name} <span className="leise">({p.adresse})</span>
              </span>
              <select
                value={einheiten.find((u) => u.dn.toLowerCase() === p.einheit_dn.toLowerCase())?.einheit_id ?? ""}
                onChange={(e) =>
                  ausfuehren(async () => {
                    await api("PATCH", `/api/v1/ad/${mandant}/postfaecher/${p.id}`, { einheit_id: e.target.value });
                    await laden();
                  }, t("verw.gespeichert"))
                }
              >
                <option value="">{t("katalog.keine_einheit")}</option>
                {einheiten.map((u) => (
                  <option key={u.einheit_id} value={u.einheit_id}>
                    {ouPfad(u.dn)}
                  </option>
                ))}
              </select>
            </label>
          ))}
        </div>
      )}
    </details>
  );
}

// --- Kacheln auf „Heute“ -----------------------------------------------------

interface AntragKurz {
  id: string;
  status: string;
  faellig_am?: string;
  mitteilung_id?: string;
  daten: Record<string, unknown>;
}

export function HeuteMitteilungen({ mandant, t }: { mandant: string; t: T }) {
  const [z, setZ] = useState<{ klaeren: number; ueberfaellig: number; eingereicht: number; rueckfrage: number; angenommen: number } | null>(null);
  const [ohneMail, setOhneMail] = useState(false);
  useEffect(() => {
    Promise.all([
      api<{ mitteilungen: unknown[] }>("GET", `/api/v1/mitteilungen/${mandant}?status=zu_klaeren`),
      api<{ antraege: AntragKurz[] }>("GET", `/api/v1/antraege/${mandant}`),
      api<{ eingerichtet: boolean; bei_mitteilung: boolean }>("GET", `/api/v1/mail/mandant/${mandant}`).catch(() => ({ eingerichtet: true, bei_mitteilung: true })),
    ])
      .then(([m, a, mail]) => {
        const heute = new Date().toISOString().slice(0, 10);
        const n = (s: string) => a.antraege.filter((x) => x.status === s).length;
        setZ({
          klaeren: m.mitteilungen.length,
          ueberfaellig: a.antraege.filter((x) => x.status === "bei_leitung" && x.faellig_am && x.faellig_am.slice(0, 10) < heute).length,
          eingereicht: n("offen"),
          rueckfrage: n("rueckfrage"),
          angenommen: n("angenommen"),
        });
        setOhneMail(!mail.eingerichtet || !mail.bei_mitteilung);
      })
      .catch(() => setZ(null));
  }, [mandant]);
  if (!z) return null;
  const kachel = (k: string, wert: number, ziel: string) => (
    <a className="kachel" href={adresse(ziel)} onClick={(e) => (e.preventDefault(), navigiere(ziel))} key={k}>
      <div className="lab">{t("heute.m_" + k)}</div>
      <div className="wert">{wert}</div>
      <div className="dazu">{t("heute.m_" + k + "_text")}</div>
    </a>
  );
  return (
    <>
      <div className="kacheln">
        {kachel("klaeren", z.klaeren, "/mitteilungen")}
        {kachel("ueberfaellig", z.ueberfaellig, "/antraege?status=bei_leitung")}
        {kachel("eingereicht", z.eingereicht, "/antraege?status=offen")}
        {kachel("rueckfrage", z.rueckfrage, "/antraege?status=rueckfrage")}
        {kachel("angenommen", z.angenommen, "/antraege?status=angenommen")}
      </div>
      {ohneMail && <p className="hinweis-text">{t("heute.m_ohne_mail")}</p>}
    </>
  );
}
