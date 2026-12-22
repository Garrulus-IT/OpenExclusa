// SPDX-License-Identifier: AGPL-3.0-only

// Verwaltung: Mandanten, Konten mit Rollen, Verzeichnisse, Benennungen,
// Audit-Log und (für den Betreiber) die Installation. Was jemand darf,
// entscheidet der Server; hier steht nur, was er anbietet.

import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  api,
  ApiError,
  type AuditEintrag,
  type Benennung,
  type Ich,
  type Konto,
  type Mandant,
} from "./api";
import { navigiere } from "./App";
import { AdEinstellungen } from "./Verzeichnis";
import { MailInstallation, MailMandant } from "./Mail";
import { Erscheinungsbild } from "./Erscheinungsbild";
import { AuditAnker } from "./Sicherheit";
import { Zst, type ZstForm } from "./Zustand";
import { datum, useT, useTexte, type T } from "./texte";
import { adresse } from "./basis";
import { Verbund } from "./Verbund";

type Reiter = "mandanten" | "konten" | "verzeichnisse" | "ad" | "mail" | "erscheinungsbild" | "benennungen" | "audit" | "verbund" | "installation";

// --- kleine Bausteine -------------------------------------------------------

export function useMeldung(t: T) {
  const [meldung, setMeldung] = useState<{ text: string; fehler: boolean } | null>(null);
  // ausfuehren bleibt über die ganze Lebenszeit dieselbe Funktion. Sonst
  // liefen Ladeeffekte mit [ausfuehren] erneut, sobald die Texte (Benennungen)
  // nachgeladen sind, und überschrieben, was schon eingetippt war.
  const tRef = useRef(t);
  tRef.current = t;
  const ausfuehren = useCallback(async (f: () => Promise<unknown>, ok?: string) => {
    setMeldung(null);
    try {
      const r = await f();
      // Eine Funktion kann statt der Erfolgsmeldung einen eigenen Text liefern
      // (z. B. „wartet auf Bestätigung“).
      if (typeof r === "string" && r) setMeldung({ text: r, fehler: false });
      else if (ok) setMeldung({ text: ok, fehler: false });
      return true;
    } catch (e) {
      const tt = tRef.current;
      setMeldung({ text: e instanceof ApiError ? tt("verw.fehler", e.message) : tt("anmeldung.fehler"), fehler: true });
      return false;
    }
  }, []);
  const anzeige = meldung ? (
    <p className={"meldung" + (meldung.fehler ? " fehler" : "")} role={meldung.fehler ? "alert" : "status"}>
      {meldung.text}
    </p>
  ) : null;
  return { ausfuehren, anzeige };
}

/** Bestätigung als echter Dialog (Tastatur, Fokus, Escape). */
function Frage({ text, onJa, onNein, ja }: { text: ReactNode; onJa: () => void; onNein: () => void; ja: string }) {
  const t = useT();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} onClose={onNein}>
      <div>{text}</div>
      <div className="reihe">
        <button className="knopf" onClick={onNein}>
          {t("verw.abbrechen")}
        </button>
        <button className="knopf voll" onClick={onJa}>
          {ja}
        </button>
      </div>
    </dialog>
  );
}

export function useFrage() {
  const [frage, setFrage] = useState<{ text: ReactNode; ja: string; f: () => void } | null>(null);
  const element = frage ? (
    <Frage
      text={frage.text}
      ja={frage.ja}
      onNein={() => setFrage(null)}
      onJa={() => {
        const f = frage.f;
        setFrage(null);
        f();
      }}
    />
  ) : null;
  return { fragen: (text: ReactNode, ja: string, f: () => void) => setFrage({ text, ja, f }), element };
}

// --- Rahmen der Verwaltung --------------------------------------------------

export function Verwaltung({
  ich,
  pfad,
  mandant: gewaehlt,
  onMandant,
}: {
  ich: Ich;
  pfad: string;
  mandant: string;
  onMandant: (id: string) => void;
}) {
  const t = useT();
  const adminMandanten = ich.mandanten.filter((m) => m.rolle === "admin");
  // Der Mandant der Seitenleiste gilt auch hier, sofern man ihn verwaltet.
  const mandant = adminMandanten.some((m) => m.id === gewaehlt) ? gewaehlt : (adminMandanten[0]?.id ?? "");
  const setMandant = onMandant;
  const reiter = (pfad.split("/")[2] || (adminMandanten.length ? "konten" : "installation")) as Reiter;

  const reiterListe: [Reiter, string][] = [];
  if (adminMandanten.length) {
    reiterListe.push(
      ["konten", t("verw.reiter_konten")],
      ["mandanten", t("verw.reiter_mandanten")],
      ["verzeichnisse", t("verw.reiter_verzeichnisse")],
      ["ad", t("ad.reiter")],
      ["verbund", t("verw.reiter_verbund")],
      ["mail", t("mail.reiter")],
      ["erscheinungsbild", t("marke.reiter")],
      ["benennungen", t("verw.reiter_benennungen")],
      ["audit", t("verw.reiter_audit")],
    );
  }
  if (!adminMandanten.length && ich.betreiber) reiterListe.push(["verbund", t("verw.reiter_verbund")]);
  if (ich.betreiber) reiterListe.push(["installation", t("verw.reiter_installation")]);
  if (!reiterListe.length) {
    return (
      <div className="seite">

        <p>{t("verw.keine_rechte")}</p>
      </div>
    );
  }
  const name = adminMandanten.find((m) => m.id === mandant)?.name ?? "";
  return (
    <div className="seite">

      {adminMandanten.length > 0 && reiter !== "installation" && reiter !== "verbund" && !adminMandanten.some((m) => m.id === gewaehlt) && (
        <label className="feld">
          <span>{t("verw.mandant")}</span>
          <select value={mandant} onChange={(e) => setMandant(e.target.value)}>
            {adminMandanten.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name}
              </option>
            ))}
          </select>
        </label>
      )}
      <nav className="reiter" aria-label={t("verw.titel")}>
        {reiterListe.map(([r, label]) => (
          <a
            key={r}
            href={adresse("/verwaltung/" + r)}
            aria-current={r === reiter ? "page" : undefined}
            onClick={(e) => {
              e.preventDefault();
              navigiere("/verwaltung/" + r);
            }}
          >
            {label}
          </a>
        ))}
      </nav>
      {reiter === "konten" && mandant && <Konten key={mandant} mandant={mandant} ich={ich} />}
      {reiter === "mandanten" && <Mandanten ich={ich} />}
      {reiter === "verzeichnisse" && mandant && (
        <Verzeichnisse key={mandant} mandant={mandant} />
      )}
      {reiter === "benennungen" && mandant && <Benennungen key={mandant} mandant={mandant} hinweis={name} />}
      {reiter === "audit" && mandant && <Audit key={mandant} mandant={mandant} />}
      {reiter === "ad" && mandant && <AdEinstellungen key={mandant} mandant={mandant} />}
      {reiter === "mail" && mandant && <MailMandant key={mandant} mandant={mandant} />}
      {reiter === "erscheinungsbild" && mandant && <Erscheinungsbild key={mandant} ebene={mandant} />}
      {reiter === "verbund" && <Verbund />}
      {reiter === "installation" && ich.betreiber && <Installation />}
    </div>
  );
}

function Konten({ mandant, ich }: { mandant: string; ich: Ich }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [konten, setKonten] = useState<Konto[] | null>(null);
  const [neu, setNeu] = useState({ email: "", anzeigename: "", passwort: "" });
  const [pw, setPw] = useState<{ id: string; wert: string } | null>(null);
  const laden = useCallback(async () => {
    const r = await api<{ benutzer: Konto[] }>("GET", `/api/v1/benutzer?mandant=${mandant}`);
    setKonten(r.benutzer);
  }, [mandant]);
  useEffect(() => {
    ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!konten) return <p>{t("verw.laedt")}</p>;
  const rolleHier = (k: Konto) => k.rollen.find((r) => r.mandant_id === mandant)?.rolle ?? "";
  return (
    <section className="panel">
      <h2>{t("verw.reiter_konten")}</h2>
      <p className="leise">{t("konten.rolle_hinweis")}</p>
      <div className="tabelle-rahmen">
        <table className="daten">
          <thead>
            <tr>
              <th>{t("konten.name")}</th>
              <th>{t("konten.email")}</th>
              <th>{t("konten.rolle")}</th>
              <th>{t("konten.zweifaktor")}</th>
              <th>{t("verw.aktionen")}</th>
            </tr>
          </thead>
          <tbody>
            {konten.map((k) => (
              <tr key={k.id}>
                <td>
                  {k.anzeigename} {k.deaktiviert && <span className="marke-art">{t("konten.gesperrt")}</span>}
                </td>
                <td>{k.email}</td>
                <td>
                  <select
                    aria-label={t("konten.rolle")}
                    value={rolleHier(k)}
                    disabled={k.id === ich.id}
                    onChange={(e) =>
                      ausfuehren(async () => {
                        const v = e.target.value;
                        if (v) await api("PUT", `/api/v1/benutzer/${k.id}/rollen/${mandant}`, { rolle: v });
                        else await api("DELETE", `/api/v1/benutzer/${k.id}/rollen/${mandant}`);
                        await laden();
                      }, t("konto.gespeichert"))
                    }
                  >
                    <option value="">{t("konten.keine_rolle")}</option>
                    <option value="admin">{t("konten.rolle_admin")}</option>
                    <option value="verwalter">{t("konten.rolle_verwalter")}</option>
                    <option value="leser">{t("konten.rolle_leser")}</option>
                    <option value="personal">{t("konten.rolle_personal")}</option>
                    <option value="antrag">{t("konten.rolle_antrag")}</option>
                  </select>
                </td>
                <td>{k.zwei_faktor_aktiv ? "✓" : "–"}</td>
                <td>
                  <div className="reihe">
                    {k.id !== ich.id && (
                      <button
                        className="klein"
                        onClick={() => ausfuehren(async () => api("PATCH", `/api/v1/benutzer/${k.id}`, { deaktiviert: !k.deaktiviert }).then(laden))}
                      >
                        {k.deaktiviert ? t("konten.entsperren") : t("konten.sperren")}
                      </button>
                    )}
                    {k.id !== ich.id && (
                      <button className="klein" onClick={() => setPw({ id: k.id, wert: "" })}>
                        {t("konten.passwort_setzen")}
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {pw && (
        <form
          className="reihe"
          onSubmit={(e) => {
            e.preventDefault();
            ausfuehren(async () => {
              await api("PUT", `/api/v1/benutzer/${pw.id}/passwort`, { passwort: pw.wert });
              setPw(null);
            }, t("konto.gespeichert"));
          }}
        >
          <label className="feld">
            <span>{t("konto.passwort_neu")}</span>
            <input type="password" autoComplete="new-password" minLength={12} value={pw.wert} onChange={(e) => setPw({ ...pw, wert: e.target.value })} required />
          </label>
          <button className="knopf voll">{t("verw.speichern")}</button>
          <button type="button" className="knopf" onClick={() => setPw(null)}>
            {t("verw.abbrechen")}
          </button>
        </form>
      )}
      <h3>{t("konten.anlegen")}</h3>
      <form
        className="reihe"
        onSubmit={(e) => {
          e.preventDefault();
          ausfuehren(async () => {
            await api("POST", "/api/v1/benutzer", { mandant_id: mandant, ...neu });
            setNeu({ email: "", anzeigename: "", passwort: "" });
            await laden();
          });
        }}
      >
        <label className="feld">
          <span>{t("konten.email")}</span>
          <input type="email" value={neu.email} onChange={(e) => setNeu({ ...neu, email: e.target.value })} required />
        </label>
        <label className="feld">
          <span>{t("konten.name")}</span>
          <input type="text" value={neu.anzeigename} onChange={(e) => setNeu({ ...neu, anzeigename: e.target.value })} required maxLength={100} />
        </label>
        <label className="feld">
          <span>{t("konten.passwort")}</span>
          <input type="password" autoComplete="new-password" minLength={12} value={neu.passwort} onChange={(e) => setNeu({ ...neu, passwort: e.target.value })} required />
        </label>
        <button className="knopf voll">{t("verw.anlegen")}</button>
      </form>
      {anzeige}
    </section>
  );
}

// --- Mandanten --------------------------------------------------------------

function Mandanten({ ich }: { ich: Ich }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Mandant[] | null>(null);
  const [neu, setNeu] = useState({ name: "", eltern: "" });
  const laden = useCallback(async () => setListe((await api<{ mandanten: Mandant[] }>("GET", "/api/v1/mandanten")).mandanten), []);
  useEffect(() => {
    ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!liste) return <p>{t("verw.laedt")}</p>;
  const admin = liste.filter((m) => m.rolle === "admin");
  return (
    <section className="panel">
      <h2>{t("verw.reiter_mandanten")}</h2>
      <table className="daten">
        <tbody>
          {liste.map((m) => (
            <tr key={m.id}>
              <td>
                <input
                  type="text"
                  defaultValue={m.name}
                  aria-label={t("mandanten.umbenennen")}
                  disabled={m.rolle !== "admin"}
                  maxLength={100}
                  onBlur={(e) => {
                    const v = e.target.value.trim();
                    if (v && v !== m.name) ausfuehren(async () => api("PATCH", `/api/v1/mandanten/${m.id}`, { name: v }).then(laden), t("konto.gespeichert"));
                  }}
                />
              </td>
              <td>{liste.find((x) => x.id === m.uebergeordnet_id)?.name ?? ""}</td>
              <td>
                {m.uebergeordnet_id && m.rolle === "admin" && (
                  <button
                    className="klein"
                    onClick={() => fragen(t("mandanten.loeschen_frage", m.name), t("verw.loeschen"), () => ausfuehren(async () => api("DELETE", `/api/v1/mandanten/${m.id}`).then(laden)))}
                  >
                    {t("verw.loeschen")}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {ich.hauptadmin && (
        <>
          <h3>{t("mandanten.anlegen")}</h3>
          <form
            className="reihe"
            onSubmit={(e) => {
              e.preventDefault();
              ausfuehren(async () => {
                await api("POST", "/api/v1/mandanten", { name: neu.name, uebergeordnet_id: neu.eltern || admin[0]?.id });
                setNeu({ name: "", eltern: "" });
                await laden();
              });
            }}
          >
            <label className="feld">
              <span>{t("verw.name")}</span>
              <input type="text" value={neu.name} onChange={(e) => setNeu({ ...neu, name: e.target.value })} required maxLength={100} />
            </label>
            <label className="feld">
              <span>{t("mandanten.unter")}</span>
              <select value={neu.eltern || admin[0]?.id} onChange={(e) => setNeu({ ...neu, eltern: e.target.value })}>
                {admin.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name}
                  </option>
                ))}
              </select>
            </label>
            <button className="knopf voll">{t("verw.anlegen")}</button>
          </form>
        </>
      )}
      {anzeige}
      {element}
    </section>
  );
}

// --- Benennungen ------------------------------------------------------------

interface BenennungDaten {
  eigene: Record<string, Record<string, Benennung>>;
  vorgabe: Record<string, Record<string, Benennung>>;
  begriffe: { Key: string }[];
  texte: string[];
}

function Benennungen({ mandant, hinweis }: { mandant: string; hinweis?: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [daten, setDaten] = useState<BenennungDaten | null>(null);
  const [lang, setLang] = useState<string>(sprache);
  const laden = useCallback(async () => setDaten(await api<BenennungDaten>("GET", "/api/v1/benennungen?mandant=" + mandant)), [mandant]);
  useEffect(() => {
    ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!daten) return <p>{t("verw.laedt")}</p>;
  const speichern = (schluessel: string, einzahl: string, mehrzahl: string) =>
    ausfuehren(async () => {
      const leer = !einzahl.trim();
      await api("PUT", "/api/v1/benennungen", {
        mandant_id: mandant,
        sprache: lang,
        schluessel,
        einzahl,
        mehrzahl,
        zuruecksetzen: leer,
      });
      await laden();
    }, t("konto.gespeichert"));
  const zeile = (key: string, mitMehrzahl: boolean, label: string) => {
    const eigen = daten.eigene[lang]?.[key];
    const vorgabe = daten.vorgabe[lang]?.[key];
    return (
      <BenennungZeile
        key={lang + key}
        label={label}
        eigen={eigen}
        vorgabe={vorgabe}
        mitMehrzahl={mitMehrzahl}
        onSpeichern={(a, b) => speichern(key, a, b)}
      />
    );
  };
  return (
    <section className="panel">
      <h2>{t("verw.reiter_benennungen")}</h2>
      <p className="leise">
        {mandant ? t("benennungen.erklaerung") : t("benennungen.erklaerung_installation")} {hinweis ? `(${hinweis})` : ""}
      </p>
      <div className="reihe">
        {["de", "en"].map((l) => (
          <button key={l} className={"knopf" + (l === lang ? " voll" : "")} aria-pressed={l === lang} onClick={() => setLang(l)}>
            {t("konto.sprache_" + l)}
          </button>
        ))}
      </div>
      <h3>{t("benennungen.begriffe")}</h3>
      {daten.begriffe.map((b) => zeile(b.Key, true, daten.vorgabe[lang]?.[b.Key]?.one ?? b.Key))}
      <h3>{t("benennungen.texte")}</h3>
      {daten.texte.map((k) => zeile(k, false, t("benennungen." + k)))}
      {anzeige}
    </section>
  );
}

function BenennungZeile(p: { label: string; eigen?: Benennung; vorgabe?: Benennung; mitMehrzahl: boolean; onSpeichern: (a: string, b: string) => void }) {
  const t = useT();
  const [a, setA] = useState(p.eigen?.one ?? "");
  const [b, setB] = useState(p.eigen?.many ?? "");
  return (
    <form
      className="reihe"
      onSubmit={(e) => {
        e.preventDefault();
        p.onSpeichern(a, b);
      }}
    >
      <label className="feld">
        <span>
          {p.label} {p.mitMehrzahl ? `· ${t("benennungen.einzahl")}` : ""}
        </span>
        <input type="text" value={a} placeholder={p.vorgabe?.one} onChange={(e) => setA(e.target.value)} maxLength={p.mitMehrzahl ? 60 : 300} />
      </label>
      {p.mitMehrzahl && (
        <label className="feld">
          <span>{t("benennungen.mehrzahl")}</span>
          <input type="text" value={b} placeholder={p.vorgabe?.many} onChange={(e) => setB(e.target.value)} maxLength={60} required={!!a} />
        </label>
      )}
      <button className="klein">{t("verw.speichern")}</button>
    </form>
  );
}

// --- Audit-Log --------------------------------------------------------------

function Audit({ mandant }: { mandant: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [liste, setListe] = useState<AuditEintrag[]>([]);
  const [mehr, setMehr] = useState(true);
  const laden = useCallback(
    async (vor?: number) => {
      const r = await api<{ eintraege: AuditEintrag[] }>("GET", `/api/v1/audit?mandant=${mandant}${vor ? "&vor=" + vor : ""}`);
      setListe((l) => (vor ? [...l, ...r.eintraege] : r.eintraege));
      setMehr(r.eintraege.length === 200);
    },
    [mandant],
  );
  useEffect(() => {
    ausfuehren(() => laden());
  }, [ausfuehren, laden]);
  return (
    <section className="panel">
      <h2>{t("verw.reiter_audit")}</h2>
      <div className="tabelle-rahmen">
        <table className="daten">
          <thead>
            <tr>
              <th>{t("audit.zeit")}</th>
              <th>{t("audit.wer")}</th>
              <th>{t("audit.aktion")}</th>
              <th>{t("audit.details")}</th>
            </tr>
          </thead>
          <tbody>
            {liste.map((e) => (
              <tr key={e.seq}>
                <td>{datum(e.zeit, sprache)}</td>
                <td>{e.wer ?? "–"}</td>
                <td>
                  <code>{e.aktion}</code> {e.details.admin_selbst === true && <span className="marke-art">{t("audit.selbst")}</span>}
                </td>
                <td>
                  <code>{JSON.stringify(e.details)}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {mehr && liste.length > 0 && (
        <button className="knopf" onClick={() => ausfuehren(() => laden(liste.at(-1)!.seq))}>
          {t("audit.mehr")}
        </button>
      )}
      {anzeige}
    </section>
  );
}

// --- Installation (Betreiber) -----------------------------------------------

function Installation() {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [wert, setWert] = useState("");
  const [code, setCode] = useState("");
  useEffect(() => {
    ausfuehren(async () => setWert((await api<{ zwei_faktor: string }>("GET", "/api/v1/einstellungen")).zwei_faktor));
  }, [ausfuehren]);
  return (
    <>
      <section className="panel">
        <h2>{t("installation.zweifaktor")}</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            ausfuehren(async () => {
              await api("PUT", "/api/v1/einstellungen", { zwei_faktor: wert, code: code.trim() });
              setCode("");
            }, t("konto.gespeichert"));
          }}
        >
          {(["admins", "alle", "freiwillig"] as const).map((w) => (
            <label key={w} className="schalter">
              <input type="radio" name="zf" checked={wert === w} onChange={() => setWert(w)} />
              <span>{t("installation.zf_" + w)}</span>
            </label>
          ))}
          <div className="reihe">
            <label className="feld">
              <span>{t("installation.code")}</span>
              <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
            </label>
            <button className="knopf voll">{t("verw.speichern")}</button>
          </div>
        </form>
        {anzeige}
      </section>
      <HttpsVerwaltung />
      <BetriebVerwaltung />
      <SicherungContainer />
      <Netzfreigabe />
      <MailInstallation />
      <AuditAnker />
      <Erscheinungsbild ebene="installation" />
      <Antraege />
      <Benennungen mandant="" />
    </>
  );
}

// --- Installation: Betriebsart --------------------------------------------------

interface BetriebStand {
  art: "eigenes-https" | "proxy";
  aus_startoptionen: boolean;
  adresse: string;
  neustart_moeglich: boolean;
  container?: boolean;
  gespeichert: { proxy_url: string; proxy_adresse: string; vertraute_proxies: string[] };
}

/** Betriebsart: HTTPS durch OpenExclusa oder hinter einem Reverse Proxy. */
function BetriebVerwaltung() {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [stand, setStand] = useState<BetriebStand | null>(null);
  const [proxy, setProxy] = useState(false);
  const [url, setUrl] = useState("");
  const [lauschen, setLauschen] = useState("");
  const [netze, setNetze] = useState("");
  const [code, setCode] = useState("");
  const laden = useCallback(async () => {
    const s = await api<BetriebStand>("GET", "/api/v1/einstellungen/betrieb");
    setStand(s);
    setProxy(!!s.gespeichert.proxy_url || s.art === "proxy");
    setUrl(s.gespeichert.proxy_url || (s.art === "proxy" ? s.adresse : ""));
    setLauschen(s.gespeichert.proxy_adresse);
    setNetze((s.gespeichert.vertraute_proxies ?? []).join("\n"));
  }, []);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!stand) return <section className="panel">{anzeige}</section>;
  return (
    <section className="panel">
      <h2>{t("betrieb.titel")}</h2>
      <p className="klein-text">{t("betrieb.text")}</p>
      {stand.aus_startoptionen && <p className="hinweis-text">{t("betrieb.startoptionen")}</p>}
      <form
        className="formular"
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            const r = await api<{ neustart: boolean }>("PUT", "/api/v1/einstellungen/betrieb", {
              proxy_url: proxy ? url.trim() : "",
              proxy_adresse: proxy ? lauschen.trim() : "",
              vertraute_proxies: proxy ? netze.split(/[\s,]+/).filter(Boolean) : [],
              code: code.trim(),
            });
            setCode("");
            await laden();
            return r.neustart ? t("betrieb.ok_neustart") : t("betrieb.ok_ohne_neustart");
          });
        }}
      >
        <fieldset className="feld">
          <legend>{t("betrieb.art")}</legend>
          <label className="haken-feld">
            <input type="radio" name="betriebsart" checked={!proxy} onChange={() => setProxy(false)} />
            <span>{t(stand.container ? "betrieb.eigenes_https_container" : "betrieb.eigenes_https")}</span>
          </label>
          <label className="haken-feld">
            <input type="radio" name="betriebsart" checked={proxy} onChange={() => setProxy(true)} />
            <span>{t("betrieb.proxy")}</span>
          </label>
        </fieldset>
        {proxy && (
          <>
            <label className="feld">
              <span>{t("betrieb.url")}</span>
              <input className="mono" value={url} placeholder="https://konten.example.com" onChange={(e) => setUrl(e.target.value)} />
            </label>
            {stand.container ? (
              <p className="klein-text">{t("betrieb.lauschen_container")}</p>
            ) : (
              <label className="feld">
                <span>{t("betrieb.lauschen")}</span>
                <input className="mono" value={lauschen} placeholder="127.0.0.1:8080" onChange={(e) => setLauschen(e.target.value)} />
              </label>
            )}
            <label className="feld">
              <span>{t("betrieb.netze")}</span>
              <textarea className="mono" rows={3} value={netze} placeholder="10.0.0.5/32" onChange={(e) => setNetze(e.target.value)} />
              <small className="leise">{t("betrieb.netze_hinweis")}</small>
            </label>
          </>
        )}
        <p className="meldung warnung">{t(stand.container ? "betrieb.warnung_container" : "betrieb.warnung")}</p>
        <label className="feld">
          <span>{t("installation.code")}</span>
          <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
        <div className="reihe">
          <button className="knopf voll">{t("verw.speichern")}</button>
        </div>
      </form>
      {anzeige}
    </section>
  );
}

// --- Installation: Sicherung (nur mit Docker) ---------------------------------

interface SicherungLauf {
  id: number;
  art: "zeitplan" | "hand" | "vor-update";
  status: "offen" | "laeuft" | "fertig" | "fehler";
  angefordert: string;
  beendet?: string;
  datei?: string;
  groesse?: number;
  sha256?: string;
  schluessel?: boolean;
  fehler?: string;
  von_version?: string;
  nach_version?: string;
  entfernt?: string;
}

interface SicherungStand {
  container: boolean;
  plan?: { aktiv: boolean; uhrzeit: string; aufbewahrung: number; schluessel_mitsichern: boolean };
  lebenszeichen?: string | null;
  schleife_aktiv?: boolean;
  ziel?: string | null;
  frei_bytes?: number | null;
  laeufe?: SicherungLauf[];
}

function groesse(b: number, sprache: string): string {
  const f = new Intl.NumberFormat(sprache === "en" ? "en-GB" : "de-DE", { maximumFractionDigits: 1 });
  if (b >= 1024 ** 3) return f.format(b / 1024 ** 3) + "\u202fGB";
  if (b >= 1024 ** 2) return f.format(b / 1024 ** 2) + "\u202fMB";
  return f.format(Math.max(1, Math.round(b / 1024))) + "\u202fKB";
}

const laufForm: Record<SicherungLauf["status"], ZstForm> = { offen: "aus", laeuft: "warn", fertig: "ok", fehler: "krit" };

/** Sicherung im Betrieb mit Docker: Zeitplan, Aufbewahrung, „Jetzt sichern“, letzte Läufe. */
function SicherungContainer() {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [stand, setStand] = useState<SicherungStand | null>(null);
  const [aktiv, setAktiv] = useState(true);
  const [uhrzeit, setUhrzeit] = useState("02:30");
  const [anzahl, setAnzahl] = useState("14");
  const [mitSchluessel, setMitSchluessel] = useState(true);
  const [code, setCode] = useState("");
  const laden = useCallback(async () => {
    const s = await api<SicherungStand>("GET", "/api/v1/einstellungen/sicherung");
    setStand(s);
    if (s.plan) {
      setAktiv(s.plan.aktiv);
      setUhrzeit(s.plan.uhrzeit);
      setAnzahl(String(s.plan.aufbewahrung));
      setMitSchluessel(s.plan.schluessel_mitsichern);
    }
  }, []);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  const offen = stand?.laeufe?.some((l) => l.status === "offen" || l.status === "laeuft") ?? false;
  useEffect(() => {
    if (!offen) return;
    const id = window.setInterval(() => void laden().catch(() => undefined), 5000);
    return () => window.clearInterval(id);
  }, [offen, laden]);
  if (!stand) return <section className="panel">{anzeige}</section>;
  if (!stand.container) return null;
  return (
    <section className="panel">
      <h2>{t("sich.titel")}</h2>
      <p className="klein-text">{t("sich.text")}</p>
      <p>
        {stand.schleife_aktiv ? (
          <Zst form="ok" text={t("sich.schleife_ok")} />
        ) : (
          <Zst form="krit" text={t("sich.schleife_aus")} />
        )}
        {stand.ziel && (
          <span className="leise">
            {" · "}
            {t("sich.ziel")}: {t("sich.ziel_volume")} <span className="mono">{stand.ziel}</span>
            {stand.frei_bytes != null && <> · {t("sich.frei")}: {groesse(stand.frei_bytes, sprache)}</>}
          </span>
        )}
      </p>
      <form
        className="formular"
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            await api("PUT", "/api/v1/einstellungen/sicherung", {
              aktiv,
              uhrzeit,
              aufbewahrung: Number(anzahl),
              schluessel_mitsichern: mitSchluessel,
              code: code.trim(),
            });
            setCode("");
            await laden();
          }, t("konto.gespeichert"));
        }}
      >
        <label className="haken-feld">
          <input type="checkbox" checked={aktiv} onChange={(e) => setAktiv(e.target.checked)} />
          <span>{t("sich.aktiv")}</span>
        </label>
        <div className="reihe">
          <label className="feld">
            <span>{t("sich.uhrzeit")}</span>
            <input type="time" value={uhrzeit} onChange={(e) => setUhrzeit(e.target.value)} required />
          </label>
          <label className="feld">
            <span>{t("sich.anzahl")}</span>
            <input type="number" min={1} max={365} value={anzahl} onChange={(e) => setAnzahl(e.target.value)} required />
          </label>
        </div>
        <label className="haken-feld">
          <input type="checkbox" checked={mitSchluessel} onChange={(e) => setMitSchluessel(e.target.checked)} />
          <span>{t("sich.schluessel")}</span>
        </label>
        <small className="leise">{t("sich.schluessel_hinweis")}</small>
        <div className="reihe">
          <label className="feld">
            <span>{t("installation.code")}</span>
            <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
          </label>
          <button className="knopf voll">{t("verw.speichern")}</button>
        </div>
      </form>
      <div className="reihe">
        <button
          type="button"
          className="knopf"
          disabled={offen}
          onClick={() =>
            void ausfuehren(async () => {
              await api("POST", "/api/v1/einstellungen/sicherung/jetzt", {});
              await laden();
            }, t("sich.angefordert"))
          }
        >
          {t("sich.jetzt")}
        </button>
      </div>
      <h3>{t("sich.laeufe")}</h3>
      {(stand.laeufe ?? []).length === 0 ? (
        <p className="leise">{t("verw.leer")}</p>
      ) : (
        <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("sich.laeufe")}>
          <table className="daten">
            <thead>
              <tr>
                <th>{t("sich.spalte_zeit")}</th>
                <th>{t("sich.spalte_art")}</th>
                <th>{t("sich.spalte_zustand")}</th>
                <th>{t("sich.spalte_datei")}</th>
                <th>{t("sich.spalte_groesse")}</th>
              </tr>
            </thead>
            <tbody>
              {(stand.laeufe ?? []).map((l) => (
                <tr key={l.id}>
                  <td>{datum(l.beendet ?? l.angefordert, sprache)}</td>
                  <td>
                    {t("sich.art_" + l.art.replace("-", "_"))}
                    {l.art === "vor-update" && l.nach_version && (
                      <span className="leise"> ({[l.von_version, l.nach_version].filter(Boolean).join(" → ")})</span>
                    )}
                  </td>
                  <td>
                    <Zst form={laufForm[l.status]} text={t("sich.status_" + l.status)} />
                    {l.fehler && <div className="leise">{l.fehler}</div>}
                  </td>
                  <td className="mono">
                    {l.datei ?? "–"}
                    {l.entfernt && <span className="leise"> ({t("sich.entfernt")})</span>}
                    {l.schluessel && <span className="leise"> + {t("sich.mit_schluessel")}</span>}
                  </td>
                  <td>{l.groesse != null ? groesse(l.groesse, sprache) : "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <details>
        <summary>{t("sich.zurueck_titel")}</summary>
        <p className="klein-text">{t("sich.zurueck_text")}</p>
        <pre className="mono">
          {"docker compose stop openexclusa\ndocker compose exec db sh /werkzeug/zurueckspielen.sh <datei>.dump\ndocker compose up -d"}
        </pre>
      </details>
      {anzeige}
    </section>
  );
}

// --- Installation: Adresse und HTTPS -----------------------------------------

interface HttpsStand {
  aktiv: boolean;
  adresse: string;
  art?: "eigene-ca" | "hochgeladen" | "einrichtung";
  namen?: string[];
  gueltig_bis?: string;
  fingerabdruck?: string;
  aussteller?: string;
  ca_fingerabdruck?: string;
  ca_gueltig_bis?: string;
}

function HttpsVerwaltung() {
  const t = useT();
  const tx = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [stand, setStand] = useState<HttpsStand | null>(null);
  const [code, setCode] = useState("");
  const [zert, setZert] = useState("");
  const [schl, setSchl] = useState("");
  const [namen, setNamen] = useState("");
  const laden = useCallback(async () => {
    const s = await api<HttpsStand>("GET", "/api/v1/einstellungen/https");
    setStand(s);
    setNamen((s.namen ?? []).join("\n"));
  }, []);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (!stand) return <section className="panel">{anzeige}</section>;
  if (!stand.aktiv)
    return (
      <section className="panel">
        <h2>{t("https.titel")}</h2>
        <p className="klein-text">{t("https.proxy", stand.adresse)}</p>
      </section>
    );
  const setzen = (body: Record<string, unknown>, ok: string) =>
    ausfuehren(async () => {
      await api("PUT", "/api/v1/einstellungen/https", { ...body, code: code.trim() });
      setCode("");
      setSchl("");
      await laden();
    }, ok);
  const codeFeld = (
    <label className="feld">
      <span>{t("installation.code")}</span>
      <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
    </label>
  );
  return (
    <section className="panel">
      <h2>{t("https.titel")}</h2>
      <dl className="dl">
        <div className="dl-paar">
          <dt>{t("einr.adresse")}</dt>
          <dd className="mono">{stand.adresse}</dd>
        </div>
        <div className="dl-paar">
          <dt>{t("einr.zert_art")}</dt>
          <dd>{t(stand.art === "eigene-ca" ? "einr.art_eigene" : "einr.art_hochgeladen")}</dd>
        </div>
        <div className="dl-paar">
          <dt>{t("einr.zert_namen")}</dt>
          <dd>{(stand.namen ?? []).join(", ")}</dd>
        </div>
        <div className="dl-paar">
          <dt>{t("einr.zert_gueltig")}</dt>
          <dd>
            {stand.gueltig_bis && datum(stand.gueltig_bis, tx.sprache)}
            {stand.art === "eigene-ca" && <> · {t("https.erneuert_selbst")}</>}
          </dd>
        </div>
        <div className="dl-paar">
          <dt>{t("einr.zert_fingerabdruck")}</dt>
          <dd className="mono fingerabdruck">{stand.fingerabdruck}</dd>
        </div>
        {stand.ca_fingerabdruck && (
          <div className="dl-paar">
            <dt>{t("einr.zert_wurzel")}</dt>
            <dd className="mono fingerabdruck">{stand.ca_fingerabdruck}</dd>
          </div>
        )}
      </dl>
      {stand.art === "eigene-ca" && (
        <div className="reihe">
          <a className="knopf" href={adresse("/openexclusa-wurzel.crt")} download>
            {t("einr.wurzel_laden")}
          </a>
          <button type="button" className="knopf" onClick={() => void setzen({ art: "erneuern" }, t("https.erneuert"))}>
            {t("https.erneuern")}
          </button>
        </div>
      )}
      <p className="klein-text">{t("https.code_hilfe")}</p>
      <details className="https-teil">
        <summary>{t("https.neue_wurzel")}</summary>
        <p className="klein-text">{t("https.neue_wurzel_hilfe")}</p>
        <form
          className="reihe"
          onSubmit={(e) => {
            e.preventDefault();
            fragen(t("https.neue_wurzel_frage"), t("https.neue_wurzel"), () => void setzen({ art: "eigene-ca" }, t("https.gespeichert")));
          }}
        >
          {codeFeld}
          <button className="knopf voll">{t("https.neue_wurzel")}</button>
        </form>
      </details>
      <details className="https-teil">
        <summary>{t("https.hochladen")}</summary>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void setzen({ art: "hochgeladen", zertifikat: zert, schluessel: schl }, t("https.gespeichert"));
          }}
        >
          <label className="feld">
            <span>{t("einr.zert_pem")}</span>
            <textarea rows={4} className="mono" value={zert} onChange={(e) => setZert(e.target.value)} spellCheck={false} required />
          </label>
          <label className="feld">
            <span>{t("einr.schluessel_pem")}</span>
            <textarea rows={4} className="mono" value={schl} onChange={(e) => setSchl(e.target.value)} spellCheck={false} required />
          </label>
          <div className="reihe">
            {codeFeld}
            <button className="knopf voll">{t("https.hochladen")}</button>
          </div>
        </form>
      </details>
      <details className="https-teil">
        <summary>{t("https.adresse_aendern")}</summary>
        <p className="klein-text">{t("https.adresse_hilfe")}</p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void ausfuehren(async () => {
              const r = await api<{ adresse: string; neustart: boolean }>("PUT", "/api/v1/einstellungen/adresse", {
                adressen: namen.split(/[\s,;]+/).filter(Boolean),
                zertifikat: stand.art === "hochgeladen" ? zert : "",
                schluessel: stand.art === "hochgeladen" ? schl : "",
                code: code.trim(),
              });
              setCode("");
              if (r.neustart) setTimeout(() => window.location.assign(r.adresse + "/verwaltung/installation"), 4000);
            }, t("https.adresse_neu"));
          }}
        >
          <label className="feld">
            <span>{t("einr.adressen")}</span>
            <textarea rows={3} value={namen} onChange={(e) => setNamen(e.target.value)} spellCheck={false} required />
            <small>{t("einr.adressen_hilfe")}</small>
          </label>
          <div className="reihe">
            {codeFeld}
            <button className="knopf voll">{t("https.adresse_aendern")}</button>
          </div>
        </form>
      </details>
      {anzeige}
      {element}
    </section>
  );
}

// --- Verzeichnisse (LDAPS, OIDC) --------------------------------------------

type Freigabe = "beantragt" | "freigegeben" | "abgelehnt";

interface GruppeZiel {
  gruppe: string;
  art: "rolle";
  mandant: string;
  rolle: string;
}

interface Anbindung {
  id: string;
  art: "ldap" | "oidc";
  mandant: string;
  mandant_name: string;
  name: string;
  url: string;
  eigene_ca: boolean;
  bind_dn: string;
  base_dn: string;
  netbios: string | null;
  verschachtelt: boolean;
  zwei_faktor: boolean;
  aktiv: boolean;
  domaenen: string[];
  domaenen_status: Record<string, Freigabe>;
  netbios_status: Freigabe;
  gruppen: GruppeZiel[];
  konten: number;
  adress_claim: string;
  sitzung_stunden: number;
}

function FreigabeName({ text, status }: { text: string; status?: Freigabe }) {
  const t = useT();
  if (!status || status === "freigegeben") return <span>{text}</span>;
  return (
    <span className={status === "abgelehnt" ? "text-krit" : "text-warn"}>
      {text} ({t("verz.status_" + status)})
    </span>
  );
}

function Verzeichnisse({ mandant }: { mandant: string }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [liste, setListe] = useState<Anbindung[] | null>(null);
  const [rueckkehr, setRueckkehr] = useState("");
  const [form, setForm] = useState<Anbindung | "ldap" | "oidc" | null>(null);
  const [test, setTest] = useState<Record<string, string>>({});
  const laden = useCallback(async () => {
    const r = await api<{ verzeichnisse: Anbindung[]; sso_rueckkehr: string }>("GET", "/api/v1/verzeichnisse");
    setListe(r.verzeichnisse);
    setRueckkehr(r.sso_rueckkehr);
  }, []);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  const eigene = (liste ?? []).filter((a) => a.mandant === mandant);
  return (
    <section className="panel">
      <h2>{t("verz.titel")}</h2>
      <p className="klein-text">{t("verz.erklaerung")}</p>
      {form === null && (
        <div className="reihe">
          <button className="knopf" onClick={() => setForm("ldap")}>
            {t("verz.neu_ldap")}
          </button>
          <button className="knopf" onClick={() => setForm("oidc")}>
            {t("verz.neu_oidc")}
          </button>
        </div>
      )}
      {form !== null && (
        <AnbindungFormular
          mandant={mandant}
          vorher={typeof form === "string" ? null : form}
          art={typeof form === "string" ? form : form.art}
          rueckkehr={rueckkehr}
          onFertig={() => {
            setForm(null);
            void ausfuehren(laden, t("konto.gespeichert"));
          }}
          onAbbrechen={() => setForm(null)}
        />
      )}
      {liste === null ? (
        <p className="leise">{t("verw.laedt")}</p>
      ) : eigene.length === 0 ? (
        <p className="leise">{t("verw.leer")}</p>
      ) : (
        <div className="tabelle-rahmen">
          <table className="daten">
            <thead>
              <tr>
                <th>{t("verw.name")}</th>
                <th>{t("verz.anmeldung")}</th>
                <th>{t("verz.gruppen")}</th>
                <th>{t("verz.konten")}</th>
                <th>{t("verw.aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {eigene.map((a) => (
                <tr key={a.id}>
                  <td>
                    {a.name}
                    <small className="leise"> {a.art === "oidc" ? "OIDC" : "LDAP"}{a.aktiv ? "" : " · " + t("verz.aus")}</small>
                  </td>
                  <td>
                    {a.domaenen.map((d, i) => (
                      <span key={d}>
                        {i > 0 && ", "}
                        <FreigabeName text={d} status={a.domaenen_status[d]} />
                      </span>
                    ))}
                    {a.netbios && (
                      <>
                        {a.domaenen.length > 0 && ", "}
                        <FreigabeName text={a.netbios + "\\"} status={a.netbios_status} />
                      </>
                    )}
                  </td>
                  <td>{a.gruppen.length}</td>
                  <td>{a.konten}</td>
                  <td>
                    <div className="reihe">
                      <button className="knopf klein" onClick={() => setForm(a)}>
                        {t("verw.aendern")}
                      </button>
                      <button
                        className="knopf klein"
                        onClick={() => {
                          setTest((x) => ({ ...x, [a.id]: t("verw.laedt") }));
                          api<{ ok: boolean; fehler?: string }>("POST", `/api/v1/verzeichnisse/${a.id}/test`, {}).then(
                            (r) => setTest((x) => ({ ...x, [a.id]: r.ok ? t("verz.test_ok") : (r.fehler ?? "") })),
                            (e) => setTest((x) => ({ ...x, [a.id]: e instanceof Error ? e.message : String(e) })),
                          );
                        }}
                      >
                        {t("verz.testen")}
                      </button>
                    </div>
                    {test[a.id] && <small role="status">{test[a.id]}</small>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {anzeige}
    </section>
  );
}

function AnbindungFormular(p: {
  mandant: string;
  vorher: Anbindung | null;
  art: "ldap" | "oidc";
  rueckkehr: string;
  onFertig: () => void;
  onAbbrechen: () => void;
}) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const v = p.vorher;
  const oidc = p.art === "oidc";
  const [name, setName] = useState(v?.name ?? "");
  const [url, setUrl] = useState(v?.url ?? "");
  const [ca, setCa] = useState("");
  const [bind, setBind] = useState(v?.bind_dn ?? "");
  const [base, setBase] = useState(v?.base_dn ?? (oidc ? "groups" : ""));
  const [passwort, setPasswort] = useState("");
  const [netbios, setNetbios] = useState(v?.netbios ?? "");
  const [domaenen, setDomaenen] = useState((v?.domaenen ?? []).join(", "));
  const [verschachtelt, setVerschachtelt] = useState(v?.verschachtelt ?? !oidc);
  const [zweiFaktor, setZweiFaktor] = useState(v?.zwei_faktor ?? false);
  const [aktiv, setAktiv] = useState(v?.aktiv ?? true);
  const [adressClaim, setAdressClaim] = useState(v?.adress_claim ?? "email");
  const [stunden, setStunden] = useState(v?.sitzung_stunden ? String(v.sitzung_stunden) : "");
  const [gruppen, setGruppen] = useState<GruppeZiel[]>(v?.gruppen ?? []);
  const [code, setCode] = useState("");
  const [mandanten, setMandanten] = useState<Mandant[]>([]);
  const { fragen, element } = useFrage();

  useEffect(() => {
    void api<{ mandanten: Mandant[] }>("GET", "/api/v1/mandanten").then((r) => setMandanten(r.mandanten.filter((m) => m.rolle === "admin")));
  }, []);

  const setzeGruppe = (i: number, g: Partial<GruppeZiel>) => setGruppen((l) => l.map((x, k) => (k === i ? { ...x, ...g } : x)));

  function senden(e: FormEvent) {
    e.preventDefault();
    const body = {
      art: p.art,
      mandant: p.mandant,
      name,
      url,
      ca,
      bind_dn: oidc ? undefined : bind,
      client_id: oidc ? bind : undefined,
      gruppen_claim: oidc ? base : undefined,
      base_dn: oidc ? undefined : base,
      adress_claim: oidc ? adressClaim : undefined,
      passwort,
      netbios: oidc ? "" : netbios,
      domaenen: domaenen.split(/[\s,;]+/).filter(Boolean),
      verschachtelt,
      zwei_faktor: zweiFaktor,
      aktiv,
      sitzung_stunden: stunden ? Number(stunden) : 0,
      gruppen,
      code: code.trim(),
    };
    void ausfuehren(async () => {
      if (v) await api("PUT", `/api/v1/verzeichnisse/${v.id}`, body);
      else await api("POST", "/api/v1/verzeichnisse", body);
      p.onFertig();
    });
  }

  return (
    <form className="panel unterpanel" onSubmit={senden}>
      <h3>{oidc ? t("verz.neu_oidc") : t("verz.neu_ldap")}</h3>
      {oidc && p.rueckkehr && (
        <p className="klein-text">
          {t("verz.rueckkehr")} <code>{p.rueckkehr}</code>
        </p>
      )}
      <div className="raster-2">
        <label className="feld">
          <span>{t("verw.name")}</span>
          <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} />
        </label>
        <label className="feld">
          <span>{oidc ? t("verz.issuer") : t("verz.url")}</span>
          <input value={url} onChange={(e) => setUrl(e.target.value)} required placeholder={oidc ? "https://login.example.com/realms/firma" : "ldaps://dc1.firma.example"} />
        </label>
        <label className="feld">
          <span>{oidc ? t("verz.client_id") : t("verz.bind_dn")}</span>
          <input value={bind} onChange={(e) => setBind(e.target.value)} required placeholder={oidc ? "" : "CN=svc-inventar,OU=Dienste,DC=firma,DC=example"} />
        </label>
        <label className="feld">
          <span>{oidc ? t("verz.secret") : t("verz.passwort")}</span>
          <input type="password" autoComplete="new-password" value={passwort} onChange={(e) => setPasswort(e.target.value)} required={!v} placeholder={v ? t("verz.unveraendert") : ""} />
        </label>
        <label className="feld">
          <span>{oidc ? t("verz.gruppen_claim") : t("verz.base_dn")}</span>
          <input value={base} onChange={(e) => setBase(e.target.value)} required />
        </label>
        {oidc ? (
          <label className="feld">
            <span>{t("verz.adress_claim")}</span>
            <select value={adressClaim} onChange={(e) => setAdressClaim(e.target.value)}>
              <option value="email">email</option>
              <option value="upn">upn</option>
              <option value="preferred_username">preferred_username</option>
            </select>
          </label>
        ) : (
          <label className="feld">
            <span>{t("verz.netbios")}</span>
            <input value={netbios} onChange={(e) => setNetbios(e.target.value)} maxLength={15} placeholder="FIRMA" />
          </label>
        )}
        <label className="feld">
          <span>{t("verz.domaenen")}</span>
          <input value={domaenen} onChange={(e) => setDomaenen(e.target.value)} placeholder="firma.example" />
        </label>
        <label className="feld">
          <span>{t("verz.stunden")}</span>
          <input inputMode="numeric" value={stunden} onChange={(e) => setStunden(e.target.value.replace(/\D/g, ""))} placeholder="12" />
        </label>
      </div>
      <label className="feld">
        <span>{t("verz.ca")}</span>
        <textarea rows={3} value={ca} onChange={(e) => setCa(e.target.value)} placeholder={v?.eigene_ca ? t("verz.ca_vorhanden") : "-----BEGIN CERTIFICATE-----"} />
      </label>
      {!oidc && (
        <label className="schalter">
          <input type="checkbox" checked={verschachtelt} onChange={(e) => setVerschachtelt(e.target.checked)} />
          <span>{t("verz.verschachtelt")}</span>
        </label>
      )}
      <label className="schalter">
        <input type="checkbox" checked={zweiFaktor} onChange={(e) => setZweiFaktor(e.target.checked)} />
        <span>{t("verz.zwei_faktor")}</span>
      </label>
      {v && (
        <label className="schalter">
          <input type="checkbox" checked={aktiv} onChange={(e) => setAktiv(e.target.checked)} />
          <span>{t("verz.aktiv")}</span>
        </label>
      )}
      <h4>{t("verz.gruppen")}</h4>
      <p className="klein-text">{t("verz.gruppen_hilfe")}</p>
      <div className="tabelle-rahmen">
        <table className="daten">
          <thead>
            <tr>
              <th>{t("verz.gruppe")}</th>
              <th>{t("verw.mandant")}</th>
              <th>{t("verz.ziel")}</th>
              <th>{t("verw.aktionen")}</th>
            </tr>
          </thead>
          <tbody>
            {gruppen.map((g, i) => {
              return (
                <tr key={i}>
                  <td>
                    <input aria-label={t("verz.gruppe")} value={g.gruppe} onChange={(e) => setzeGruppe(i, { gruppe: e.target.value })} required />
                  </td>
                  <td>
                    <select aria-label={t("verw.mandant")} value={g.mandant} onChange={(e) => setzeGruppe(i, { mandant: e.target.value })}>
                      {mandanten.map((m) => (
                        <option key={m.id} value={m.id}>
                          {m.name}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <select aria-label={t("verz.ziel")} value={g.rolle} onChange={(e) => setzeGruppe(i, { rolle: e.target.value })}>
                      {(["admin", "verwalter", "leser", "personal", "antrag"] as const).map((r) => (
                        <option key={r} value={r}>
                          {t("konten.rolle_" + r)}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <button type="button" className="knopf klein" onClick={() => setGruppen((l) => l.filter((_, k) => k !== i))}>
                      {t("verw.entfernen")}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <button type="button" className="knopf" onClick={() => setGruppen((l) => [...l, { gruppe: "", art: "rolle", mandant: p.mandant, rolle: "leser" }])}>
        {t("verz.gruppe_neu")}
      </button>
      <div className="reihe">
        <label className="feld">
          <span>{t("installation.code")}</span>
          <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
        </label>
        <button type="button" className="knopf" onClick={p.onAbbrechen}>
          {t("verw.abbrechen")}
        </button>
        {v && (
          <button
            type="button"
            className="knopf gefahr"
            onClick={() =>
              fragen(t("verz.loeschen_frage", v.name), t("verw.loeschen"), () =>
                void ausfuehren(async () => {
                  await api("DELETE", `/api/v1/verzeichnisse/${v.id}`, { code: code.trim() });
                  p.onFertig();
                }),
              )
            }
          >
            {t("verw.loeschen")}
          </button>
        )}
        <button className="knopf voll">{t("verw.speichern")}</button>
      </div>
      {anzeige}
      {element}
    </form>
  );
}

// --- Installation: Netzfreigabe und Anträge ---------------------------------

interface Antrag {
  verzeichnis: string;
  name: string;
  mandant: string;
  art: "domaene" | "netbios";
  wert: string;
  zustand: Freigabe;
  seit: string;
  konflikt: boolean;
}

function Netzfreigabe() {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [netze, setNetze] = useState("");
  const [code, setCode] = useState("");
  useEffect(() => {
    void ausfuehren(async () => setNetze((await api<{ netze: string[] }>("GET", "/api/v1/einstellungen/netzfreigabe")).netze.join("\n")));
  }, [ausfuehren]);
  return (
    <section className="panel">
      <h2>{t("netz.titel")}</h2>
      <p className="klein-text">{t("netz.erklaerung")}</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            const r = await api<{ netze: string[] }>("PUT", "/api/v1/einstellungen/netzfreigabe", {
              netze: netze.split(/[\s,;]+/).filter(Boolean),
              code: code.trim(),
            });
            setNetze(r.netze.join("\n"));
            setCode("");
          }, t("konto.gespeichert"));
        }}
      >
        <label className="feld">
          <span>{t("netz.netze")}</span>
          <textarea rows={4} value={netze} onChange={(e) => setNetze(e.target.value)} placeholder="10.20.0.0/24" />
        </label>
        <div className="reihe">
          <label className="feld">
            <span>{t("installation.code")}</span>
            <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
          </label>
          <button className="knopf voll">{t("verw.speichern")}</button>
        </div>
      </form>
      {anzeige}
    </section>
  );
}

function Antraege() {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [liste, setListe] = useState<Antrag[] | null>(null);
  const laden = useCallback(async () => setListe((await api<{ antraege: Antrag[] }>("GET", "/api/v1/anmeldeantraege")).antraege), []);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  const entscheiden = (a: Antrag, freigeben: boolean) =>
    void ausfuehren(async () => {
      await api("POST", "/api/v1/anmeldeantraege", { verzeichnis: a.verzeichnis, art: a.art, wert: a.wert, freigeben });
      await laden();
    });
  return (
    <section className="panel">
      <h2>{t("antrag.titel")}</h2>
      <p className="klein-text">{t("antrag.erklaerung")}</p>
      {liste && liste.length === 0 && <p className="leise">{t("verw.leer")}</p>}
      {liste && liste.length > 0 && (
        <div className="tabelle-rahmen">
          <table className="daten">
            <thead>
              <tr>
                <th>{t("verw.mandant")}</th>
                <th>{t("verw.name")}</th>
                <th>{t("antrag.wert")}</th>
                <th>{t("antrag.zustand")}</th>
                <th>{t("verw.aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {liste.map((a) => (
                <tr key={a.verzeichnis + a.art + a.wert}>
                  <td>{a.mandant}</td>
                  <td>{a.name}</td>
                  <td>
                    {a.art === "netbios" ? a.wert + "\\" : a.wert}
                    {a.konflikt && <small className="text-krit"> {t("antrag.konflikt")}</small>}
                  </td>
                  <td>{t("verz.status_" + a.zustand)}</td>
                  <td>
                    <div className="reihe">
                      {a.zustand !== "freigegeben" && (
                        <button className="knopf klein" onClick={() => entscheiden(a, true)}>
                          {t("antrag.freigeben")}
                        </button>
                      )}
                      {a.zustand !== "abgelehnt" && (
                        <button className="knopf klein" onClick={() => entscheiden(a, false)}>
                          {t("antrag.ablehnen")}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {anzeige}
    </section>
  );
}
