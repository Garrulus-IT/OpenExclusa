// SPDX-License-Identifier: AGPL-3.0-only

// Protokolle zu Eintritt, Wechsel und Austritt: Liste mit Suche und
// Filtern, Einzelansicht mit PDF, Stand der Ablage im DMS und Ticket,
// Ticket-Verweis und Personalnummer nachtragen, erneut senden. Dazu die
// Einstellungen der Anbindungen (Verwaltung › Active Directory) und die
// Protokolle eines Kontos in dessen Ansicht.

import { useCallback, useEffect, useState } from "react";
import { api, apiDatei } from "./api";
import { navigiere } from "./App";
import { adresse } from "./basis";
import { datum, useT, useTexte, type T } from "./texte";
import { useMeldung } from "./Verwaltung";
import { Zst, type ZstForm } from "./Zustand";

export interface Protokoll {
  id: string;
  nummer: number;
  art: "eintritt" | "wechsel" | "austritt";
  konto_id: string;
  name: string;
  anmeldename: string;
  personalnummer: string;
  einheit: string;
  stichtag: string;
  erstellt_am: string;
  erstellt_von: string;
  ticket: string;
  ticket_link?: string;
  dms_status: "aus" | "offen" | "gesendet" | "fehler" | "aufgegeben";
  dms_id?: string;
  dms_sha256?: string;
  dms_gesendet_am?: string;
  dms_naechster?: string;
  dms_fehler?: string;
  ticket_status: "aus" | "offen" | "angelegt" | "fehler" | "aufgegeben";
  ticket_nummer?: number;
  ticket_adresse?: string;
  ticket_fehler?: string;
  pruefsumme?: string;
  inhalt?: {
    mandant?: string;
    schritte?: string[];
    gruppen_dazu?: string[];
    gruppen_weg?: string[];
    von?: string;
    nach?: string;
    auftraege?: { nummer: number; dienstleister: string; text: string }[];
    grund?: string;
    hinweise?: string[];
    automatisch?: boolean;
    vier_augen?: { beantragt_von: string; bestaetigt_von: string };
    antrag?: { nummer: number; gestellt_von?: string; entschieden_von?: string; antwort?: string };
    mail?: string;
    titel?: string;
  };
}

function tag(iso: string, sprache: string): string {
  const [j, m, d] = iso.split("-");
  return sprache === "en" ? `${d}/${m}/${j}` : `${d}.${m}.${j}`;
}

const DMS_FORM: Record<Protokoll["dms_status"], ZstForm> = { aus: "aus", offen: "warn", gesendet: "ok", fehler: "krit", aufgegeben: "krit" };
const TICKET_FORM: Record<Protokoll["ticket_status"], ZstForm> = { aus: "aus", offen: "warn", angelegt: "ok", fehler: "krit", aufgegeben: "krit" };

function DmsZustand({ p, t }: { p: Protokoll; t: T }) {
  return <Zst form={DMS_FORM[p.dms_status]} text={t("prot.dms_" + p.dms_status)} />;
}

function TicketVerweis({ p, t }: { p: Protokoll; t: T }) {
  if (p.ticket && p.ticket_link)
    return (
      <a href={p.ticket_link} target="_blank" rel="noopener noreferrer">
        {t("prot.ticket_nr", p.ticket)}
      </a>
    );
  if (p.ticket) return <span>{t("prot.ticket_nr", p.ticket)}</span>;
  if (p.ticket_status !== "aus") return <Zst form={TICKET_FORM[p.ticket_status]} text={t("prot.ticket_" + p.ticket_status)} />;
  return <span className="leise">–</span>;
}

async function pdfLaden(mandant: string, p: Protokoll) {
  const b = await apiDatei("GET", `/api/v1/ad/${mandant}/protokolle/${p.id}/pdf`);
  const url = URL.createObjectURL(new Blob([b], { type: "application/pdf" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `Protokoll-${p.nummer}-${p.anmeldename || p.konto_id}.pdf`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Seite „Protokolle“. */
export function ProtokollSeite({ mandant, rolle }: { mandant: string; rolle: string }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const q = new URLSearchParams(window.location.search);
  const [suche, setSuche] = useState(q.get("suche") ?? "");
  const [art, setArt] = useState(q.get("art") ?? "");
  const [status, setStatus] = useState(q.get("status") ?? "");
  const [liste, setListe] = useState<Protokoll[] | null>(null);
  const [offen, setOffen] = useState(q.get("id") ?? "");
  const { ausfuehren, anzeige } = useMeldung(t);
  const laden = useCallback(async () => {
    const p = new URLSearchParams();
    if (suche.trim()) p.set("suche", suche.trim());
    if (art) p.set("art", art);
    if (status) p.set("status", status);
    const r = await api<{ protokolle: Protokoll[] }>("GET", `/api/v1/ad/${mandant}/protokolle?${p.toString()}`);
    setListe(r.protokolle);
  }, [mandant, suche, art, status]);
  useEffect(() => {
    const h = setTimeout(() => void ausfuehren(laden), suche ? 250 : 0);
    return () => clearTimeout(h);
  }, [laden, ausfuehren, suche]);
  return (
    <div className="seite">
      <section className="panel">
        <div className="kopfzeile">
          <h2>{t("prot.titel")}</h2>
        </div>
        <p className="leise">{t("prot.text")}</p>
        <div className="reihe filter-reihe">
          <input
            type="search"
            className="suche-feld"
            aria-label={t("prot.suche")}
            placeholder={t("prot.suche")}
            value={suche}
            maxLength={100}
            onChange={(e) => setSuche(e.target.value)}
          />
          <select aria-label={t("prot.art")} value={art} onChange={(e) => setArt(e.target.value)}>
            <option value="">{t("prot.alle_arten")}</option>
            <option value="eintritt">{t("prot.art_eintritt")}</option>
            <option value="wechsel">{t("prot.art_wechsel")}</option>
            <option value="austritt">{t("prot.art_austritt")}</option>
          </select>
          <select aria-label={t("prot.status")} value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">{t("prot.alle_status")}</option>
            <option value="offen">{t("prot.filter_offen")}</option>
            <option value="fehler">{t("prot.filter_fehler")}</option>
            <option value="gesendet">{t("prot.filter_gesendet")}</option>
          </select>
        </div>
        {anzeige}
      </section>
      {offen && <ProtokollAnsicht key={offen} mandant={mandant} id={offen} darf={rolle === "admin" || rolle === "verwalter"} onZu={() => setOffen("")} onGeaendert={() => void ausfuehren(laden)} />}
      {liste && liste.length === 0 && (
        <section className="panel leer">
          <p>{t("prot.leer")}</p>
        </section>
      )}
      {liste && liste.length > 0 && (
        <section className="panel">
          <div className="tabelle-rahmen">
            <table className="daten">
              <thead>
                <tr>
                  <th>{t("prot.nr")}</th>
                  <th>{t("prot.vorgang")}</th>
                  <th>{t("prot.person")}</th>
                  <th>{t("prot.stichtag")}</th>
                  <th>{t("prot.dms")}</th>
                  <th>{t("prot.ticket")}</th>
                </tr>
              </thead>
              <tbody>
                {liste.map((p) => (
                  <tr key={p.id} aria-current={offen === p.id ? "true" : undefined}>
                    <td className="mono">{p.nummer}</td>
                    <td>{t("prot.art_" + p.art)}</td>
                    <td>
                      <a
                        href={adresse(`/protokolle?id=${p.id}`)}
                        onClick={(e) => {
                          e.preventDefault();
                          setOffen(p.id);
                          window.scrollTo({ top: 0, behavior: "smooth" });
                        }}
                      >
                        {p.name || p.anmeldename}
                      </a>
                      <small className="block leise">
                        {p.anmeldename}
                        {p.personalnummer && " · " + t("prot.pnr_kurz", p.personalnummer)}
                      </small>
                    </td>
                    <td>{tag(p.stichtag, sprache)}</td>
                    <td>
                      <DmsZustand p={p} t={t} />
                    </td>
                    <td>
                      <TicketVerweis p={p} t={t} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {liste.length === 100 && <p className="leise">{t("prot.mehr")}</p>}
        </section>
      )}
    </div>
  );
}

/** Einzelansicht eines Protokolls. */
function ProtokollAnsicht({
  mandant,
  id,
  darf,
  onZu,
  onGeaendert,
}: {
  mandant: string;
  id: string;
  darf: boolean;
  onZu: () => void;
  onGeaendert: () => void;
}) {
  const t = useT();
  const sprache = useTexte().sprache;
  const [p, setP] = useState<Protokoll | null>(null);
  const [f, setF] = useState({ ticket: "", personalnummer: "" });
  const { ausfuehren, anzeige } = useMeldung(t);
  const laden = useCallback(async () => {
    const r = await api<{ protokoll: Protokoll }>("GET", `/api/v1/ad/${mandant}/protokolle/${id}`);
    setP(r.protokoll);
    setF({ ticket: r.protokoll.ticket, personalnummer: r.protokoll.personalnummer });
  }, [mandant, id]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!p) return <section className="panel">{anzeige}</section>;
  const i = p.inhalt ?? {};
  const senden = (ziel: "dms" | "ticket") =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/ad/${mandant}/protokolle/${p.id}/senden`, { ziel });
      await laden();
      onGeaendert();
    }, t("prot.ok_senden_" + ziel));
  return (
    <section className="panel protokoll" aria-label={t("prot.nr_lang", p.nummer)}>
      <div className="kopfzeile">
        <h3>
          <span className="leise mono">#{p.nummer}</span> {t("prot.art_" + p.art)}: {p.name || p.anmeldename}
        </h3>
        <div className="reihe">
          <button type="button" className="knopf voll" onClick={() => void ausfuehren(() => pdfLaden(mandant, p))}>
            {t("prot.pdf")}
          </button>
          <button type="button" className="knopf" onClick={onZu}>
            {t("prot.schliessen")}
          </button>
        </div>
      </div>
      {anzeige}
      <dl className="dl">
        <div className="dl-paar">
          <dt>{t("prot.vorgang")}</dt>
          <dd>
            {t("prot.art_" + p.art)} · {t("prot.zum", tag(p.stichtag, sprache))}
          </dd>
        </div>
        <div className="dl-paar">
          <dt>{t("prot.anmeldename")}</dt>
          <dd>
            <a href={adresse("/konten/" + p.konto_id)} onClick={(e) => (e.preventDefault(), navigiere("/konten/" + p.konto_id))}>
              {p.anmeldename}
            </a>
          </dd>
        </div>
        <div className="dl-paar">
          <dt>{t("prot.personalnummer")}</dt>
          <dd>{p.personalnummer || "–"}</dd>
        </div>
        <div className="dl-paar">
          <dt>{t("prot.einheit")}</dt>
          <dd>{p.einheit || "–"}</dd>
        </div>
        <div className="dl-paar">
          <dt>{t("prot.ausgefuehrt")}</dt>
          <dd>
            {datum(p.erstellt_am, sprache)} · {i.automatisch ? t("prot.automatisch", p.erstellt_von || "–") : p.erstellt_von || "–"}
          </dd>
        </div>
        {i.vier_augen && (
          <div className="dl-paar">
            <dt>{t("prot.vier_augen")}</dt>
            <dd>{t("prot.vier_augen_text", i.vier_augen.beantragt_von, i.vier_augen.bestaetigt_von)}</dd>
          </div>
        )}
        {i.antrag && (
          <div className="dl-paar">
            <dt>{t("prot.antrag")}</dt>
            <dd>
              {t("prot.antrag_text", i.antrag.nummer, i.antrag.gestellt_von ?? "–", i.antrag.entschieden_von ?? "–")}
              {i.antrag.antwort && <small className="block leise">{i.antrag.antwort}</small>}
            </dd>
          </div>
        )}
        <div className="dl-paar">
          <dt>{t("prot.ticket")}</dt>
          <dd>
            <TicketVerweis p={p} t={t} />
            {p.ticket_fehler && <small className="block fehler-text">{p.ticket_fehler}</small>}
          </dd>
        </div>
        <div className="dl-paar">
          <dt>{t("prot.dms")}</dt>
          <dd>
            <DmsZustand p={p} t={t} />
            {p.dms_status === "gesendet" && p.dms_gesendet_am && (
              <small className="block leise">
                {t("prot.dms_am", datum(p.dms_gesendet_am, sprache), p.dms_id ?? "–")}
              </small>
            )}
            {(p.dms_status === "offen" || p.dms_status === "fehler") && p.dms_naechster && (
              <small className="block leise">{t("prot.dms_naechster", datum(p.dms_naechster, sprache))}</small>
            )}
            {p.dms_fehler && <small className="block fehler-text">{p.dms_fehler}</small>}
          </dd>
        </div>
      </dl>
      {(i.von || i.nach || (i.schritte?.length ?? 0) + (i.gruppen_dazu?.length ?? 0) + (i.gruppen_weg?.length ?? 0) > 0) && (
        <>
          <h4>{t("prot.aenderungen")}</h4>
          <ul className="liste-punkte">
            {(i.von || i.nach) && <li>{t("prot.von_nach", i.von ?? "–", i.nach ?? "–")}</li>}
            {i.schritte?.map((s, n) => <li key={"s" + n}>{s}</li>)}
            {i.gruppen_dazu?.map((g) => <li key={"d" + g}>{t("prot.gruppe_dazu", g)}</li>)}
            {i.gruppen_weg?.map((g) => <li key={"w" + g}>{t("prot.gruppe_weg", g)}</li>)}
          </ul>
        </>
      )}
      {(i.auftraege?.length ?? 0) > 0 && (
        <>
          <h4>{t("prot.auftraege")}</h4>
          <ul className="liste-punkte">
            {i.auftraege!.map((a) => (
              <li key={a.nummer}>{t("prot.auftrag", a.nummer, a.dienstleister, a.text)}</li>
            ))}
          </ul>
        </>
      )}
      {i.grund && (
        <>
          <h4>{t("prot.grund")}</h4>
          <p className="notiz-text">{i.grund}</p>
        </>
      )}
      {(i.hinweise?.length ?? 0) > 0 && (
        <>
          <h4>{t("prot.hinweise")}</h4>
          <ul className="liste-punkte">
            {i.hinweise!.map((h, n) => (
              <li key={n}>{h}</li>
            ))}
          </ul>
        </>
      )}
      {p.pruefsumme && <p className="leise klein-text mono umbruch">{t("prot.pruefsumme", p.pruefsumme)}</p>}
      {darf && (
        <div className="unterpanel stapel">
          {p.dms_status !== "gesendet" ? (
            <form
              className="formular"
              onSubmit={(e) => {
                e.preventDefault();
                void ausfuehren(async () => {
                  await api("PUT", `/api/v1/ad/${mandant}/protokolle/${p.id}`, f);
                  await laden();
                  onGeaendert();
                }, t("konto.gespeichert"));
              }}
            >
              <p className="leise">{t("prot.nachtragen_text")}</p>
              <div className="reihe">
                <label className="feld">
                  <span>{t("prot.ticket")}</span>
                  <input value={f.ticket} maxLength={50} onChange={(e) => setF({ ...f, ticket: e.target.value })} />
                </label>
                <label className="feld">
                  <span>{t("prot.personalnummer")}</span>
                  <input value={f.personalnummer} maxLength={50} onChange={(e) => setF({ ...f, personalnummer: e.target.value })} />
                </label>
              </div>
              <div className="reihe">
                <button className="knopf">{t("prot.speichern")}</button>
                {p.dms_status !== "aus" && (
                  <button type="button" className="knopf voll" onClick={() => void senden("dms")}>
                    {t("prot.jetzt_dms")}
                  </button>
                )}
                {p.dms_status === "aus" && (
                  <button type="button" className="knopf" onClick={() => void senden("dms")}>
                    {t("prot.doch_dms")}
                  </button>
                )}
              </div>
            </form>
          ) : (
            <p className="leise">{t("prot.im_dms_fest")}</p>
          )}
          {p.ticket_status !== "angelegt" && (
            <div className="reihe">
              <button type="button" className="knopf" onClick={() => void senden("ticket")}>
                {p.ticket_status === "aus" ? t("prot.ticket_anlegen") : t("prot.ticket_erneut")}
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

/** Protokolle eines Kontos (in der Kontoansicht). */
export function KontoProtokolle({ mandant, kontoId, stand }: { mandant: string; kontoId: string; stand?: number }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const [liste, setListe] = useState<Protokoll[]>([]);
  useEffect(() => {
    let weg = false;
    api<{ protokolle: Protokoll[] }>("GET", `/api/v1/ad/${mandant}/protokolle?konto=${kontoId}`)
      .then((r) => !weg && setListe(r.protokolle))
      .catch(() => undefined);
    return () => {
      weg = true;
    };
  }, [mandant, kontoId, stand]);
  if (liste.length === 0) return null;
  return (
    <div className="unterpanel">
      <h3>{t("prot.titel")}</h3>
      <ul className="liste-schlicht">
        {liste.map((p) => (
          <li key={p.id} className="reihe zwischen">
            <a href={adresse(`/protokolle?id=${p.id}`)} onClick={(e) => (e.preventDefault(), navigiere(`/protokolle?id=${p.id}`))}>
              #{p.nummer} {t("prot.art_" + p.art)} · {tag(p.stichtag, sprache)}
            </a>
            <span className="reihe">
              <DmsZustand p={p} t={t} />
              <TicketVerweis p={p} t={t} />
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

interface Anbindung {
  dms_aktiv: boolean;
  dms_url: string;
  dms_repo: string;
  dms_quelle: string;
  dms_kategorie: string;
  dms_felder: Record<string, string>;
  dms_arten: string[];
  dms_ca_pem: string;
  dms_schluessel?: string;
  dms_schluessel_da: boolean;
  ticket_aktiv: boolean;
  ticket_url: string;
  ticket_arten: string[];
  ticket_prioritaet: string;
  ticket_link: string;
  ticket_ca_pem: string;
  ticket_schluessel?: string;
  ticket_schluessel_da: boolean;
  inventar_aktiv: boolean;
  inventar_url: string;
  inventar_ca_pem: string;
  inventar_schluessel?: string;
  inventar_schluessel_da: boolean;
  wiki_aktiv: boolean;
  wiki_url: string;
  wiki_mandant: string;
  wiki_suche: string;
  wiki_ca_pem: string;
  wiki_schluessel?: string;
  wiki_schluessel_da: boolean;
  akte_frist_monate: number;
  felder_verfuegbar?: string[];
}

type Ziel = "dms" | "ticket" | "inventar" | "wiki";

const ARTEN = ["eintritt", "wechsel", "austritt"] as const;

/** Anbindungen an DMS und Ticketsystem (OpenPforte), nur Admins. */
export function AnbindungenVerwaltung({ mandant }: { mandant: string }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [a, setA] = useState<Anbindung | null>(null);
  const [weg, setWeg] = useState({ dms: false, ticket: false, inventar: false, wiki: false });
  const [probe, setProbe] = useState<{ ziel: string; ok: boolean; text: string } | null>(null);
  const laden = useCallback(async () => {
    const r = await api<{ anbindungen: Anbindung }>("GET", `/api/v1/ad/${mandant}/anbindungen`);
    setA({ ...r.anbindungen, dms_schluessel: "", ticket_schluessel: "", inventar_schluessel: "", wiki_schluessel: "" });
    setWeg({ dms: false, ticket: false, inventar: false, wiki: false });
  }, [mandant]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!a) return null;
  const nutzlast = () => {
    const x: Record<string, unknown> = { ...a };
    delete x.felder_verfuegbar;
    // Leeres Feld: Schlüssel behalten (weglassen); „entfernen“: leer senden.
    for (const z of ["dms", "ticket", "inventar", "wiki"] as Ziel[]) {
      delete x[z + "_schluessel_da"];
      if (weg[z]) x[z + "_schluessel"] = "";
      else if (!x[z + "_schluessel"]) delete x[z + "_schluessel"];
    }
    return x;
  };
  const pruefen = (ziel: Ziel) =>
    ausfuehren(async () => {
      setProbe(null);
      const r = await api<{ ok: boolean; meldung: string }>("POST", `/api/v1/ad/${mandant}/anbindungen/pruefen`, { ...nutzlast(), ziel });
      setProbe({ ziel, ok: r.ok, text: r.meldung });
    });
  const Schluessel = ({ ziel, platzhalter }: { ziel: "inventar" | "wiki"; platzhalter: string }) => (
    <>
      <label className="feld">
        <span>{t("anb.schluessel")}</span>
        <input
          type="password"
          autoComplete="off"
          placeholder={a[`${ziel}_schluessel_da`] ? t("anb.schluessel_da") : platzhalter}
          value={a[`${ziel}_schluessel`] ?? ""}
          disabled={weg[ziel]}
          onChange={(e) => setA({ ...a, [`${ziel}_schluessel`]: e.target.value })}
        />
      </label>
      {a[`${ziel}_schluessel_da`] && (
        <label className="haken-feld">
          <input type="checkbox" checked={weg[ziel]} onChange={(e) => setWeg({ ...weg, [ziel]: e.target.checked })} />
          <span>{t("anb.schluessel_weg")}</span>
        </label>
      )}
    </>
  );
  const haken = (liste: string[], art: string, an: boolean) => (an ? [...new Set([...liste, art])] : liste.filter((x) => x !== art));
  const ProbeMeldung = ({ ziel }: { ziel: string }) =>
    probe && probe.ziel === ziel ? (
      <p className={"meldung" + (probe.ok ? "" : " fehler")} role={probe.ok ? "status" : "alert"}>
        {probe.text}
      </p>
    ) : null;
  return (
    <section className="panel">
      <h2>{t("anb.titel")}</h2>
      <p className="leise">{t("anb.text")}</p>
      <form
        className="formular"
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            await api("PUT", `/api/v1/ad/${mandant}/anbindungen`, nutzlast());
            await laden();
          }, t("konto.gespeichert"));
        }}
      >
        <fieldset className="unterpanel">
          <legend>{t("anb.dms")}</legend>
          <label className="haken-feld">
            <input type="checkbox" checked={a.dms_aktiv} onChange={(e) => setA({ ...a, dms_aktiv: e.target.checked })} />
            <span>{t("anb.dms_aktiv")}</span>
          </label>
          <p className="leise">{t("anb.dms_text")}</p>
          <label className="feld">
            <span>{t("anb.adresse")}</span>
            <input type="url" placeholder="https://dms.intern.example" value={a.dms_url} onChange={(e) => setA({ ...a, dms_url: e.target.value })} />
          </label>
          <div className="reihe">
            <label className="feld">
              <span>{t("anb.repo")}</span>
              <input value={a.dms_repo} onChange={(e) => setA({ ...a, dms_repo: e.target.value })} />
            </label>
            <label className="feld">
              <span>{t("anb.kategorie")}</span>
              <input value={a.dms_kategorie} onChange={(e) => setA({ ...a, dms_kategorie: e.target.value })} />
            </label>
            <label className="feld">
              <span>{t("anb.quelle")}</span>
              <input className="mono" value={a.dms_quelle} onChange={(e) => setA({ ...a, dms_quelle: e.target.value })} />
            </label>
          </div>
          <label className="feld">
            <span>{t("anb.schluessel")}</span>
            <input
              type="password"
              autoComplete="off"
              placeholder={a.dms_schluessel_da ? t("anb.schluessel_da") : ""}
              value={a.dms_schluessel ?? ""}
              disabled={weg.dms}
              onChange={(e) => setA({ ...a, dms_schluessel: e.target.value })}
            />
          </label>
          {a.dms_schluessel_da && (
            <label className="haken-feld">
              <input type="checkbox" checked={weg.dms} onChange={(e) => setWeg({ ...weg, dms: e.target.checked })} />
              <span>{t("anb.schluessel_weg")}</span>
            </label>
          )}
          <div className="feld">
            <span>{t("anb.dms_arten")}</span>
            <div className="reihe">
              {ARTEN.map((x) => (
                <label key={x} className="haken-feld">
                  <input type="checkbox" checked={a.dms_arten.includes(x)} onChange={(e) => setA({ ...a, dms_arten: haken(a.dms_arten, x, e.target.checked) })} />
                  <span>{t("prot.art_" + x)}</span>
                </label>
              ))}
            </div>
          </div>
          <details>
            <summary>{t("anb.felder")}</summary>
            <p className="leise">{t("anb.felder_text")}</p>
            <div className="raster-felder">
              {(a.felder_verfuegbar ?? []).map((k) => (
                <label key={k} className="feld">
                  <span>{t("anb.feld_" + k)}</span>
                  <input
                    className="mono"
                    placeholder={t("anb.feld_leer")}
                    value={a.dms_felder[k] ?? ""}
                    onChange={(e) => setA({ ...a, dms_felder: { ...a.dms_felder, [k]: e.target.value } })}
                  />
                </label>
              ))}
            </div>
          </details>
          <details>
            <summary>{t("anb.ca")}</summary>
            <textarea className="mono" rows={5} value={a.dms_ca_pem} onChange={(e) => setA({ ...a, dms_ca_pem: e.target.value })} />
          </details>
          <div className="reihe">
            <button type="button" className="knopf" onClick={() => void pruefen("dms")}>
              {t("anb.pruefen")}
            </button>
          </div>
          <ProbeMeldung ziel="dms" />
        </fieldset>

        <fieldset className="unterpanel">
          <legend>{t("anb.ticket")}</legend>
          <label className="haken-feld">
            <input type="checkbox" checked={a.ticket_aktiv} onChange={(e) => setA({ ...a, ticket_aktiv: e.target.checked })} />
            <span>{t("anb.ticket_aktiv")}</span>
          </label>
          <p className="leise">{t("anb.ticket_text")}</p>
          <label className="feld">
            <span>{t("anb.adresse")}</span>
            <input type="url" placeholder="https://pforte.intern.example" value={a.ticket_url} onChange={(e) => setA({ ...a, ticket_url: e.target.value })} />
          </label>
          <label className="feld">
            <span>{t("anb.schluessel")}</span>
            <input
              type="password"
              autoComplete="off"
              placeholder={a.ticket_schluessel_da ? t("anb.schluessel_da") : "opt1.…"}
              value={a.ticket_schluessel ?? ""}
              disabled={weg.ticket}
              onChange={(e) => setA({ ...a, ticket_schluessel: e.target.value })}
            />
          </label>
          {a.ticket_schluessel_da && (
            <label className="haken-feld">
              <input type="checkbox" checked={weg.ticket} onChange={(e) => setWeg({ ...weg, ticket: e.target.checked })} />
              <span>{t("anb.schluessel_weg")}</span>
            </label>
          )}
          <div className="feld">
            <span>{t("anb.ticket_arten")}</span>
            <div className="reihe">
              {ARTEN.map((x) => (
                <label key={x} className="haken-feld">
                  <input
                    type="checkbox"
                    checked={a.ticket_arten.includes(x)}
                    onChange={(e) => setA({ ...a, ticket_arten: haken(a.ticket_arten, x, e.target.checked) })}
                  />
                  <span>{t("prot.art_" + x)}</span>
                </label>
              ))}
            </div>
          </div>
          <div className="reihe">
            <label className="feld">
              <span>{t("anb.prioritaet")}</span>
              <select value={a.ticket_prioritaet} onChange={(e) => setA({ ...a, ticket_prioritaet: e.target.value })}>
                {["low", "normal", "high", "urgent"].map((x) => (
                  <option key={x} value={x}>
                    {t("anb.prio_" + x)}
                  </option>
                ))}
              </select>
            </label>
            <label className="feld">
              <span>{t("anb.link")}</span>
              <input
                className="mono"
                placeholder={a.ticket_url ? a.ticket_url.replace(/\/$/, "") + "/tickets/{nummer}" : "https://…/tickets/{nummer}"}
                value={a.ticket_link}
                onChange={(e) => setA({ ...a, ticket_link: e.target.value })}
              />
            </label>
          </div>
          <details>
            <summary>{t("anb.ca")}</summary>
            <textarea className="mono" rows={5} value={a.ticket_ca_pem} onChange={(e) => setA({ ...a, ticket_ca_pem: e.target.value })} />
          </details>
          <div className="reihe">
            <button type="button" className="knopf" onClick={() => void pruefen("ticket")}>
              {t("anb.pruefen")}
            </button>
          </div>
          <ProbeMeldung ziel="ticket" />
        </fieldset>

        <fieldset className="unterpanel">
          <legend>{t("anb.inventar")}</legend>
          <label className="haken-feld">
            <input type="checkbox" checked={a.inventar_aktiv} onChange={(e) => setA({ ...a, inventar_aktiv: e.target.checked })} />
            <span>{t("anb.inventar_aktiv")}</span>
          </label>
          <p className="leise">{t("anb.inventar_text")}</p>
          <label className="feld">
            <span>{t("anb.adresse")}</span>
            <input type="url" placeholder="https://inventar.intern.example" value={a.inventar_url} onChange={(e) => setA({ ...a, inventar_url: e.target.value })} />
          </label>
          {Schluessel({ ziel: "inventar", platzhalter: "oi_…" })}
          <details>
            <summary>{t("anb.ca")}</summary>
            <textarea className="mono" rows={5} value={a.inventar_ca_pem} onChange={(e) => setA({ ...a, inventar_ca_pem: e.target.value })} />
          </details>
          <div className="reihe">
            <button type="button" className="knopf" onClick={() => void pruefen("inventar")}>
              {t("anb.pruefen")}
            </button>
          </div>
          <ProbeMeldung ziel="inventar" />
        </fieldset>

        <fieldset className="unterpanel">
          <legend>{t("anb.wiki")}</legend>
          <label className="haken-feld">
            <input type="checkbox" checked={a.wiki_aktiv} onChange={(e) => setA({ ...a, wiki_aktiv: e.target.checked })} />
            <span>{t("anb.wiki_aktiv")}</span>
          </label>
          <p className="leise">{t("anb.wiki_text")}</p>
          <label className="feld">
            <span>{t("anb.adresse")}</span>
            <input type="url" placeholder="https://wiki.intern.example" value={a.wiki_url} onChange={(e) => setA({ ...a, wiki_url: e.target.value })} />
          </label>
          {Schluessel({ ziel: "wiki", platzhalter: "oc_…" })}
          <div className="reihe">
            <label className="feld">
              <span>{t("anb.wiki_mandant")}</span>
              <input className="mono" value={a.wiki_mandant} onChange={(e) => setA({ ...a, wiki_mandant: e.target.value })} />
            </label>
            <label className="feld">
              <span>{t("anb.wiki_suche")}</span>
              <input className="mono" value={a.wiki_suche} maxLength={200} placeholder="{einheit} {abteilung}" onChange={(e) => setA({ ...a, wiki_suche: e.target.value })} />
            </label>
          </div>
          <details>
            <summary>{t("anb.ca")}</summary>
            <textarea className="mono" rows={5} value={a.wiki_ca_pem} onChange={(e) => setA({ ...a, wiki_ca_pem: e.target.value })} />
          </details>
          <div className="reihe">
            <button type="button" className="knopf" onClick={() => void pruefen("wiki")}>
              {t("anb.pruefen")}
            </button>
          </div>
          <ProbeMeldung ziel="wiki" />
        </fieldset>

        <fieldset className="unterpanel">
          <legend>{t("anb.frist")}</legend>
          <p className="leise">{t("anb.frist_text")}</p>
          <label className="feld schmal-feld">
            <span>{t("anb.frist_monate")}</span>
            <input
              type="number"
              min={1}
              max={120}
              value={a.akte_frist_monate}
              onChange={(e) => setA({ ...a, akte_frist_monate: Number(e.target.value) || 0 })}
            />
          </label>
        </fieldset>
        <p className="leise">{t("anb.netz_hinweis")}</p>
        {anzeige}
        <div className="reihe">
          <button className="knopf voll">{t("anb.speichern")}</button>
        </div>
      </form>
    </section>
  );
}
