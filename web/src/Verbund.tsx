// SPDX-License-Identifier: AGPL-3.0-only

// Verwaltung › Verbund: Verbindungen zu anderen Programmen bestätigen, prüfen
// und trennen (docs/verbund.md). Ein Antrag bewirkt nichts, bevor ein Admin den
// Mandanten gewählt und mit einem frischen Code bestätigt hat. Schreibrechte und
// die Abfrage von Personen sind einzeln anzukreuzen.

import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api } from "./api";
import { datum, useT, useTexte } from "./texte";

interface Eintrag {
  id: string;
  rolle: "anbieter" | "antragsteller";
  art: string;
  produkt: string;
  name: string | null;
  adresse: string | null;
  antwort: boolean;
  zustand: "vorschlag" | "bestaetigt" | "verbunden" | "abgelehnt" | "getrennt" | "abgelaufen";
  mandant: string | null;
  freigegeben: boolean;
  gewaehlt: string[];
  erstellt: string;
  ablauf: string;
  kennzeichen: string;
  netz_fehlt: boolean;
  angebot?: Record<string, string>;
  ziel?: string;
}
interface Art {
  art: string;
  rolle: string;
  partner: string[];
  zusatz: { name: string; pflicht: boolean }[];
  eins_von: boolean;
  braucht: Record<string, string>;
  netz: boolean;
}
interface Daten {
  adresse: string;
  hauptadmin: boolean;
  betreiber: boolean;
  arten: Art[];
  eintraege: Eintrag[];
  mandanten: { id: string; name: string; eigen: boolean }[];
}
interface Wahl {
  an: boolean;
  mandant: string;
  zusatz: string[];
  angaben: Record<string, string>;
  netz: boolean;
}

const PROGRAMME: Record<string, string> = {
  openwacht: "OpenWacht",
  openpforte: "OpenPforte",
  openinventar: "OpenInventar",
  openchronik: "OpenChronik",
  openexclusa: "OpenExclusa",
};
const programm = (p: string) => PROGRAMME[p] ?? p;

// Was der Einrichter vorschlägt, stellt niemand von Hand als Antrag.
const stellbar = (a: Art) => a.rolle === "antragsteller" && !a.partner.includes("einrichter");

const netzziel = (e: Eintrag) => {
  const a = e.ziel || e.adresse;
  return a ? new URL(a.replace(/^ldaps:/, "https:")).hostname : "";
};

function speichern(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

type Liste = { id: string; name: string }[];

/** auswahlLaden: Auswahl je Mandant für Angaben wie Team, Stufe oder Zielbereich. */
export function Verbund({ auswahlLaden = {} }: { auswahlLaden?: Record<string, (mandant: string) => Promise<Liste>> }) {
  const t = useT();
  const { sprache } = useTexte();
  const [d, setD] = useState<Daten | null>(null);
  const [wahl, setWahl] = useState<Record<string, Wahl>>({});
  const [auswahl, setAuswahl] = useState<Record<string, Liste>>({});
  const [code, setCode] = useState("");
  const [meldung, setMeldung] = useState<{ art: "ok" | "fehler"; text: ReactNode } | null>(null);
  const [frage, setFrage] = useState<{ text: string; ja: string; f: () => Promise<string | void> } | null>(null);
  const [beschaeftigt, setBeschaeftigt] = useState(false);
  const [neu, setNeu] = useState({ art: "", mandant: "" });
  const [datei, setDatei] = useState<{ name: string; inhalt: string; mandant: string } | null>(null);
  const dateiFeld = useRef<HTMLInputElement>(null);

  const laden = useCallback(async () => setD(await api<Daten>("GET", "/api/v1/verbund")), []);
  const tu = useCallback(
    async (f: () => Promise<string | void>) => {
      setMeldung(null);
      setBeschaeftigt(true);
      try {
        const text = await f();
        await laden();
        if (text) setMeldung({ art: "ok", text });
      } catch (e) {
        setMeldung({ art: "fehler", text: e instanceof Error ? e.message : String(e) });
      } finally {
        setBeschaeftigt(false);
      }
    },
    [laden],
  );
  useEffect(() => {
    tu(async () => undefined);
  }, [tu]);

  if (!d) return meldung ? <p className="meldung fehler">{meldung.text}</p> : null;

  const eigene = d.mandanten.filter((m) => m.eigen);
  const name = (id: string | null) => d.mandanten.find((m) => m.id === id)?.name ?? "–";
  const artVon = (e: Eintrag) => d.arten.find((a) => a.rolle === e.rolle && a.art === e.art && a.partner.includes(e.produkt));
  const offen = d.eintraege.filter((e) => e.zustand === "vorschlag" || e.zustand === "bestaetigt");
  const stehen = d.eintraege.filter((e) => e.zustand === "verbunden");
  const erledigt = d.eintraege.filter((e) => !offen.includes(e) && !stehen.includes(e));
  // Ein Mandant wird nie erraten: vorbelegt nur, was feststeht.
  const wahlVon = (e: Eintrag): Wahl =>
    wahl[e.id] ?? { an: false, mandant: e.mandant ?? (eigene.length === 1 ? (eigene[0]?.id ?? "") : ""), zusatz: [], angaben: {}, netz: false };
  const auswahlHolen = (m: string) => {
    for (const [k, holen] of Object.entries(auswahlLaden)) {
      if (m && !auswahl[k + m]) holen(m).then((l) => setAuswahl((x) => ({ ...x, [k + m]: l })), () => undefined);
    }
  };
  const setze = (e: Eintrag, neu: Partial<Wahl>) => {
    const w = { ...wahlVon(e), ...neu };
    setWahl((x) => ({ ...x, [e.id]: w }));
    if (w.an) auswahlHolen(w.mandant);
  };
  // Bestätigen kann, wer den Mandanten verwaltet: der Hauptadmin immer, andere
  // erst nach der Freigabe durch den Betreiber.
  const darf = (e: Eintrag) => e.zustand === "vorschlag" && !!e.adresse && eigene.length > 0 && (d.hauptadmin || e.freigegeben);
  const gewaehlt = offen.filter((e) => darf(e) && wahlVon(e).an);
  const fertig = (e: Eintrag) => {
    const w = wahlVon(e);
    const a = artVon(e);
    if (!a || !w.mandant) return false;
    if (a.zusatz.some((z) => z.pflicht && !w.zusatz.includes(z.name)) || (a.eins_von && !w.zusatz.length)) return false;
    return Object.entries(a.braucht).every(([k, bei]) => (bei && !w.zusatz.includes(bei)) || !!w.angaben[k]?.trim());
  };

  const bestaetigen = (ev: FormEvent) => {
    ev.preventDefault();
    tu(async () => {
      const r = await api<{ fehler: Record<string, string> }>("POST", "/api/v1/verbund/bestaetigen", {
        code,
        eintraege: gewaehlt.map((e) => {
          const w = wahlVon(e);
          const noetig = Object.entries(artVon(e)?.braucht ?? {}).filter(([, bei]) => !bei || w.zusatz.includes(bei));
          return { id: e.id, mandant: w.mandant, zusatz: w.zusatz, angaben: Object.fromEntries(noetig.map(([k]) => [k, w.angaben[k] ?? ""])), netz: w.netz };
        }),
      });
      setWahl({});
      const schief = Object.entries(r.fehler);
      if (schief.length) {
        await laden();
        throw new Error(schief.map(([, f]) => f).join(" "));
      }
      return t("verbund.bestaetigt", gewaehlt.length);
    }).finally(() => setCode(""));
  };

  const mandantWahl = (wert: string, onWert: (v: string) => void, liste = eigene) => (
    <label className="feld">
      <span>{t("verbund.mandant")}</span>
      <select value={wert} onChange={(e) => onWert(e.target.value)} required>
        <option value="">{t("verbund.bitte_waehlen")}</option>
        {liste.map((m) => (
          <option key={m.id} value={m.id}>
            {m.name}
          </option>
        ))}
      </select>
    </label>
  );
  const holen = (e: Eintrag) =>
    tu(async () => {
      const r = await api<{ datei: string }>("GET", `/api/v1/verbund/${e.id}/datei`);
      speichern(`verbund-${e.rolle === "anbieter" ? "antwort" : "antrag"}-${e.produkt}-${e.id.slice(0, 6)}.json`, r.datei);
    });

  return (
    <>
      <section className="panel verbund">
        <h2>{t("verbund.titel")}</h2>
        <p className="leise">{t("verbund.hinweis")}</p>
        <p className="leise">
          {t("verbund.eigene_adresse")} <code>{d.adresse}</code>
        </p>
        {meldung && (
          <p className={"meldung " + meldung.art} role={meldung.art === "fehler" ? "alert" : "status"}>
            {meldung.text}
          </p>
        )}

        <h3>{t("verbund.offen")}</h3>
        {offen.length === 0 && <p className="leise">{t("verbund.offen_leer")}</p>}
        <form onSubmit={bestaetigen}>
          <ul className="verbund-liste">
            {offen.map((e) => (
              <Vorschlag
                key={e.id}
                e={e}
                art={artVon(e)}
                w={wahlVon(e)}
                darf={darf(e)}
                betreiber={d.betreiber}
                gesperrt={beschaeftigt}
                auswahl={Object.fromEntries(Object.keys(auswahlLaden).map((k) => [k, auswahl[k + wahlVon(e).mandant] ?? []]))}
                mandant={mandantWahl(wahlVon(e).mandant, (v) => setze(e, { mandant: v, angaben: {} }))}
                mandantName={e.mandant ? name(e.mandant) : ""}
                onWahl={(neu) => setze(e, neu)}
                onDatei={e.rolle === "antragsteller" && e.produkt !== "einrichter" ? () => holen(e) : undefined}
                onAblehnen={() =>
                  setFrage({
                    text: t("verbund.ablehnen_frage", e.name ?? programm(e.produkt)),
                    ja: t("verbund.ablehnen"),
                    f: () => api("POST", `/api/v1/verbund/${e.id}/ablehnen`),
                  })
                }
                freigabe={
                  d.betreiber && e.zustand === "vorschlag" && !e.freigegeben && !d.hauptadmin ? (
                    <Freigabe
                      start={e.mandant ?? ""}
                      wahl={(w, s) => mandantWahl(w, s, d.mandanten)}
                      onFrei={(m) =>
                        tu(async () => {
                          await api("POST", `/api/v1/verbund/${e.id}/freigeben`, { mandant: m });
                          return t("verbund.freigegeben_ok", name(m));
                        })
                      }
                    />
                  ) : null
                }
              />
            ))}
          </ul>
          {offen.some(darf) && (
            <div className="reihe">
              <label className="feld">
                <span>{t("verbund.code")}</span>
                <input inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={code} onChange={(e) => setCode(e.target.value)} required />
              </label>
              <button className="knopf voll" disabled={beschaeftigt || !code || !gewaehlt.length || !gewaehlt.every(fertig)}>
                {t("verbund.bestaetigen", gewaehlt.length)}
              </button>
            </div>
          )}
        </form>

        <h3>{t("verbund.verbunden")}</h3>
        {stehen.length === 0 && <p className="leise">{t("verbund.verbunden_leer")}</p>}
        <ul className="verbund-liste">
          {stehen.map((e) => {
            const eigen = eigene.some((m) => m.id === e.mandant);
            return (
              <li key={e.id}>
                <p>{t(`verbund.satz_${e.rolle}_${e.art}`, e.name ?? programm(e.produkt))}</p>
                <p className="leise">
                  <span>{t("verbund.fuer", name(e.mandant))}</span> <code>{e.adresse}</code>
                </p>
                {e.gewaehlt.length > 0 && <p className="leise">{e.gewaehlt.map((z) => t(`verbund.zusatz_${z}`)).join(" · ")}</p>}
                {eigen && (
                  <div className="verbund-knoepfe">
                    {e.rolle === "antragsteller" && (
                      <button
                        className="klein"
                        disabled={beschaeftigt}
                        onClick={() =>
                          tu(async () => {
                            const r = await api<{ ok: boolean; fehler?: string }>("POST", `/api/v1/verbund/${e.id}/pruefen`);
                            if (!r.ok) throw new Error(r.fehler);
                            return t("verbund.pruefen_ok", e.name ?? programm(e.produkt));
                          })
                        }
                      >
                        {t("verbund.pruefen")}
                      </button>
                    )}
                    {e.rolle === "anbieter" && new Date(e.ablauf) > new Date() && (
                      <button className="klein" disabled={beschaeftigt} onClick={() => holen(e)}>
                        {t("verbund.antwort_datei")}
                      </button>
                    )}
                    <button
                      className="klein"
                      disabled={beschaeftigt}
                      onClick={() =>
                        setFrage({
                          text: t("verbund.trennen_frage", e.name ?? programm(e.produkt)),
                          ja: t("verbund.trennen"),
                          f: () => api("POST", `/api/v1/verbund/${e.id}/trennen`),
                        })
                      }
                    >
                      {t("verbund.trennen")}
                    </button>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
        {erledigt.length > 0 && (
          <details>
            <summary>{t("verbund.erledigt", erledigt.length)}</summary>
            <ul className="verbund-liste">
              {erledigt.map((e) => (
                <li key={e.id}>
                  <p>
                    {t(`verbund.satz_${e.rolle}_${e.art}`, e.name ?? programm(e.produkt))} <span className="marke-art">{t("verbund.zustand_" + e.zustand)}</span>
                  </p>
                  <p className="leise">{datum(e.erstellt, sprache)}</p>
                </li>
              ))}
            </ul>
          </details>
        )}
      </section>

      {eigene.length > 0 && (
        <section className="panel verbund">
          <h2>{t("verbund.datei_titel")}</h2>
          <p className="leise">{t("verbund.datei_hinweis")}</p>
          {d.arten.some(stellbar) && (<form
            className="reihe"
            onSubmit={(ev) => {
              ev.preventDefault();
              const [art = "", partner = ""] = neu.art.split("|");
              tu(async () => {
                const r = await api<{ id: string; datei: string }>("POST", "/api/v1/verbund/antrag", { mandant: neu.mandant, art, partner });
                speichern(`verbund-antrag-${partner}-${r.id.slice(0, 6)}.json`, r.datei);
                return t("verbund.antrag_ok", programm(partner));
              });
            }}
          >
            <label className="feld">
              <span>{t("verbund.antrag_art")}</span>
              <select value={neu.art} onChange={(e) => setNeu({ ...neu, art: e.target.value })} required>
                <option value="">{t("verbund.bitte_waehlen")}</option>
                {d.arten
                  .filter(stellbar)
                  .flatMap((a) =>
                    a.partner.map((p) => (
                      <option key={a.art + p} value={`${a.art}|${p}`}>
                        {programm(p) + ": " + t(`verbund.kurz_${a.art}`)}
                      </option>
                    )),
                  )}
              </select>
            </label>
            {mandantWahl(neu.mandant, (v) => setNeu({ ...neu, mandant: v }))}
            <button className="knopf" disabled={beschaeftigt || !neu.art || !neu.mandant}>
              {t("verbund.antrag_stellen")}
            </button>
          </form>)}
          <form
            className="reihe"
            onSubmit={(ev) => {
              ev.preventDefault();
              if (!datei) return;
              tu(async () => {
                const r = await api<{ typ: string }>("POST", "/api/v1/verbund/datei", { mandant: datei.mandant, datei: datei.inhalt });
                setDatei(null);
                if (dateiFeld.current) dateiFeld.current.value = "";
                return t(r.typ === "antrag" ? "verbund.datei_antrag_ok" : "verbund.datei_antwort_ok");
              });
            }}
          >
            <label className="feld">
              <span>{t("verbund.datei_waehlen")}</span>
              <input
                ref={dateiFeld}
                type="file"
                accept=".json,application/json"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  setDatei(f && f.size <= 65536 ? { name: f.name, inhalt: await f.text(), mandant: datei?.mandant ?? "" } : null);
                }}
              />
            </label>
            {datei && mandantWahl(datei.mandant, (v) => setDatei({ ...datei, mandant: v }))}
            <button className="knopf" disabled={beschaeftigt || !datei?.mandant}>
              {t("verbund.datei_einspielen")}
            </button>
          </form>
        </section>
      )}
      {frage && (
        <Rueckfrage
          text={frage.text}
          ja={frage.ja}
          nein={t("verbund.abbrechen")}
          onNein={() => setFrage(null)}
          onJa={() => {
            const f = frage.f;
            setFrage(null);
            tu(f);
          }}
        />
      )}
    </>
  );
}

function Vorschlag({
  e,
  art,
  w,
  darf,
  betreiber,
  gesperrt,
  auswahl,
  mandant,
  mandantName,
  onWahl,
  onDatei,
  onAblehnen,
  freigabe,
}: {
  e: Eintrag;
  art: Art | undefined;
  w: Wahl;
  darf: boolean;
  betreiber: boolean;
  gesperrt: boolean;
  auswahl: Record<string, Liste>;
  mandant: ReactNode;
  mandantName: string;
  onWahl: (neu: Partial<Wahl>) => void;
  onDatei?: () => void;
  onAblehnen: () => void;
  freigabe: ReactNode;
}) {
  const t = useT();
  const { sprache } = useTexte();
  const id = useId();
  const anderes = e.name ?? programm(e.produkt);
  const satz = t(`verbund.satz_${e.rolle}_${e.art}`, anderes);
  return (
    <li>
      {darf ? (
        <label className="schalter">
          <input type="checkbox" checked={w.an} onChange={(ev) => onWahl({ an: ev.target.checked })} aria-describedby={id} />
          <span>{satz}</span>
        </label>
      ) : (
        <p>{satz}</p>
      )}
      <p className="leise" id={id}>
        {e.adresse ? <code>{e.adresse}</code> : t("verbund.ohne_adresse")}
        <br />
        {t("verbund.kennzeichen")} <code>{e.kennzeichen}</code> · {t("verbund.gilt_bis", datum(e.ablauf, sprache))}
      </p>
      {e.angebot && <Angebot e={e} />}
      {e.zustand === "bestaetigt" && <p className="leise">{t("verbund.wartet_antwort", anderes, mandantName)}</p>}
      {e.zustand === "vorschlag" && !e.adresse && <p className="leise">{t("verbund.erst_antwort", anderes)}</p>}
      {e.zustand === "vorschlag" && e.adresse && !darf && !freigabe && <p className="leise">{t("verbund.freigabe_noetig")}</p>}
      {darf && w.an && art && (
        <div className="verbund-wahl">
          {mandant}
          {art.zusatz.length > 0 && (
            <fieldset>
              <legend>{t("verbund.rechte")}</legend>
              {art.zusatz.map((z) => (
                <label key={z.name} className="schalter">
                  <input
                    type="checkbox"
                    checked={w.zusatz.includes(z.name)}
                    onChange={(ev) => onWahl({ zusatz: ev.target.checked ? [...w.zusatz, z.name] : w.zusatz.filter((x) => x !== z.name) })}
                  />
                  <span>
                    {t(`verbund.zusatz_${z.name}`)}
                    {z.pflicht && <small className="leise"> {t("verbund.pflicht")}</small>}
                  </span>
                </label>
              ))}
            </fieldset>
          )}
          {Object.entries(art.braucht)
            .filter(([, bei]) => !bei || w.zusatz.includes(bei))
            .sort()
            .reverse()
            .map(([k]) =>
              auswahl[k] ? (
                <label key={k} className="feld">
                  <span>{t("verbund.angabe_" + k)}</span>
                  <select value={w.angaben[k] ?? ""} onChange={(ev) => onWahl({ angaben: { ...w.angaben, [k]: ev.target.value } })} required>
                    <option value="">{t("verbund.bitte_waehlen")}</option>
                    {auswahl[k].map((x) => (
                      <option key={x.id} value={x.id}>
                        {x.name}
                      </option>
                    ))}
                  </select>
                </label>
              ) : (
                <label key={k} className="feld">
                  <span>{t("verbund.angabe_" + k)}</span>
                  <input type="email" value={w.angaben[k] ?? ""} onChange={(ev) => onWahl({ angaben: { ...w.angaben, [k]: ev.target.value } })} required />
                  <small>{t("verbund.angabe_absender_hilfe")}</small>
                </label>
              ),
            )}
          {e.netz_fehlt &&
            (betreiber ? (
              <label className="schalter">
                <input type="checkbox" checked={w.netz} onChange={(ev) => onWahl({ netz: ev.target.checked })} />
                <span>{t("verbund.netz", netzziel(e))}</span>
              </label>
            ) : (
              <p className="meldung warnung">{t("verbund.netz_fehlt", netzziel(e))}</p>
            ))}
        </div>
      )}
      {freigabe}
      <div className="verbund-knoepfe">
        {onDatei && (
          <button type="button" className="klein" disabled={gesperrt} onClick={onDatei}>
            {t("verbund.antrag_datei")}
          </button>
        )}
        <button type="button" className="klein" disabled={gesperrt} onClick={onAblehnen}>
          {t("verbund.ablehnen")}
        </button>
      </div>
    </li>
  );
}

/** Was ein Vorschlag des Einrichters enthält. */
function Angebot({ e }: { e: Eintrag }) {
  return (
    <ul>
      {Object.values(e.angebot ?? {}).map((x) => (
        <li key={x}>{x}</li>
      ))}
    </ul>
  );
}

function Freigabe({ start, wahl, onFrei }: { start: string; wahl: (w: string, setze: (v: string) => void) => ReactNode; onFrei: (m: string) => void }) {
  const t = useT();
  const [m, setM] = useState(start);
  return (
    <div className="verbund-wahl">
      <p className="leise">{t("verbund.freigabe_hinweis")}</p>
      {wahl(m, setM)}
      <button type="button" className="klein" disabled={!m} onClick={() => onFrei(m)}>
        {t("verbund.freigeben")}
      </button>
    </div>
  );
}

function Rueckfrage({ text, ja, nein, onJa, onNein }: { text: string; ja: string; nein: string; onJa: () => void; onNein: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} onClose={onNein} aria-labelledby={id}>
      <p id={id}>{text}</p>
      <div className="reihe">
        <button className="knopf" onClick={onNein}>
          {nein}
        </button>
        <button className="knopf voll" onClick={onJa}>
          {ja}
        </button>
      </div>
    </dialog>
  );
}
