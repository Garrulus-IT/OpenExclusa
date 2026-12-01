// SPDX-License-Identifier: AGPL-3.0-only

// Mail: Versand der Installation (Betreiber) und je Mandant: wohin neue
// Anträge gemeldet werden, welche Hinweise gehen, eigene Texte und der
// Postausgang. Kennwörter stehen nie in einer Mail.

import { useEffect, useState } from "react";
import { api } from "./api";
import { datum, useT, useTexte } from "./texte";
import { useMeldung } from "./Verwaltung";
import { Zst } from "./Zustand";

interface MailEinstellungen {
  server: string;
  port: number;
  sicherheit: "tls" | "starttls";
  benutzer: string;
  kennwort_gesetzt: boolean;
  absender: string;
  absender_name: string;
  ca_pem: string;
}

export function MailInstallation() {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [e, setE] = useState<MailEinstellungen | null>(null);
  const [kennwort, setKennwort] = useState("");
  const [loeschen, setLoeschen] = useState(false);
  const [code, setCode] = useState("");
  useEffect(() => {
    void ausfuehren(async () => setE(await api<MailEinstellungen>("GET", "/api/v1/mail")));
  }, [ausfuehren]);
  if (!e) return null;
  const set = (p: Partial<MailEinstellungen>) => setE({ ...e, ...p });
  return (
    <section className="panel">
      <h2>{t("mail.titel")}</h2>
      <p className="klein-text">{t("mail.erklaerung")}</p>
      <form
        onSubmit={(ev) => {
          ev.preventDefault();
          void ausfuehren(async () => {
            const body: Record<string, unknown> = { ...e, code: code.trim() };
            if (kennwort !== "" || loeschen) body.kennwort = loeschen ? "" : kennwort;
            await api("PUT", "/api/v1/mail", body);
            setKennwort("");
            setLoeschen(false);
            setCode("");
            setE(await api<MailEinstellungen>("GET", "/api/v1/mail"));
          }, t("konto.gespeichert"));
        }}
      >
        <div className="raster-2">
          <label className="feld">
            <span>{t("mail.server")}</span>
            <input value={e.server} onChange={(x) => set({ server: x.target.value })} placeholder="mail.example.com" />
          </label>
          <label className="feld">
            <span>{t("mail.port")}</span>
            <input type="number" min={1} max={65535} value={e.port} onChange={(x) => set({ port: Number(x.target.value) })} />
          </label>
          <label className="feld">
            <span>{t("mail.sicherheit")}</span>
            <select value={e.sicherheit} onChange={(x) => set({ sicherheit: x.target.value as "tls" | "starttls" })}>
              <option value="starttls">{t("mail.starttls")}</option>
              <option value="tls">{t("mail.tls")}</option>
            </select>
          </label>
          <label className="feld">
            <span>{t("mail.benutzer")}</span>
            <input value={e.benutzer} onChange={(x) => set({ benutzer: x.target.value })} autoComplete="off" />
          </label>
          <label className="feld">
            <span>{e.kennwort_gesetzt ? t("mail.kennwort_neu") : t("mail.kennwort")}</span>
            <input type="password" value={kennwort} onChange={(x) => setKennwort(x.target.value)} autoComplete="new-password" disabled={loeschen} />
          </label>
          {e.kennwort_gesetzt && (
            <label className="haken-feld">
              <input type="checkbox" checked={loeschen} onChange={(x) => setLoeschen(x.target.checked)} />
              <span>{t("mail.kennwort_loeschen")}</span>
            </label>
          )}
          <label className="feld">
            <span>{t("mail.absender")}</span>
            <input type="email" value={e.absender} onChange={(x) => set({ absender: x.target.value })} placeholder="it@example.com" />
          </label>
          <label className="feld">
            <span>{t("mail.absender_name")}</span>
            <input value={e.absender_name} onChange={(x) => set({ absender_name: x.target.value })} maxLength={100} />
          </label>
        </div>
        <label className="feld">
          <span>{t("mail.ca")}</span>
          <textarea rows={3} value={e.ca_pem} onChange={(x) => set({ ca_pem: x.target.value })} placeholder="-----BEGIN CERTIFICATE-----" />
        </label>
        <p className="klein-text">{t("mail.hinweis_netz")}</p>
        <div className="reihe">
          <label className="feld">
            <span>{t("installation.code")}</span>
            <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(x) => setCode(x.target.value)} required />
          </label>
          <button className="knopf voll">{t("verw.speichern")}</button>
          <button
            type="button"
            className="knopf"
            onClick={() =>
              void ausfuehren(async () => {
                const r = await api<{ an: string }>("POST", "/api/v1/mail/test", {});
                return r;
              }, t("mail.test_ok"))
            }
          >
            {t("mail.test")}
          </button>
        </div>
      </form>
      {anzeige}
    </section>
  );
}

interface Vorlage {
  art: string;
  sprache: "de" | "en";
  betreff: string;
  text: string;
  eigene: boolean;
  platzhalter: string[];
}

interface MandantMail {
  postfach: string;
  bei_antrag: boolean;
  bei_entscheidung: boolean;
  bei_zugang: boolean;
  darf_aendern: boolean;
  eingerichtet: boolean;
  vorlagen: Vorlage[];
}

interface AusgangZeile {
  art: string;
  an: string;
  betreff: string;
  erstellt_am: string;
  gesendet_am?: string;
  zustand: "wartet" | "gesendet" | "aufgegeben";
  versuche: number;
  fehler?: string;
}

export function MailMandant({ mandant }: { mandant: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [m, setM] = useState<MandantMail | null>(null);
  const [ausgang, setAusgang] = useState<AusgangZeile[]>([]);
  const [offen, setOffen] = useState("");
  const laden = async () => {
    const x = await api<MandantMail>("GET", `/api/v1/mail/mandant/${mandant}`);
    setM(x);
    if (x.darf_aendern) setAusgang((await api<{ mails: AusgangZeile[] }>("GET", `/api/v1/mail/mandant/${mandant}/ausgang`)).mails);
  };
  useEffect(() => {
    void ausfuehren(laden);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ausfuehren, mandant]);
  if (!m) return <>{anzeige}</>;
  const aus = !m.darf_aendern;
  return (
    <>
      <section className="panel">
        <h2>{t("mail.mandant_titel")}</h2>
        {!m.eingerichtet && <p className="meldung warnung">{t("mail.nicht_eingerichtet")}</p>}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void ausfuehren(async () => {
              await api("PUT", `/api/v1/mail/mandant/${mandant}`, {
                postfach: m.postfach.trim(),
                bei_antrag: m.bei_antrag,
                bei_entscheidung: m.bei_entscheidung,
                bei_zugang: m.bei_zugang,
              });
            }, t("konto.gespeichert"));
          }}
        >
          <label className="feld">
            <span>{t("mail.postfach")}</span>
            <input type="email" value={m.postfach} disabled={aus} onChange={(e) => setM({ ...m, postfach: e.target.value })} placeholder="it-team@example.com" />
            <small>{t("mail.postfach_hinweis")}</small>
          </label>
          {(["bei_antrag", "bei_entscheidung", "bei_zugang"] as const).map((k) => (
            <label key={k} className="haken-feld">
              <input type="checkbox" checked={m[k]} disabled={aus} onChange={(e) => setM({ ...m, [k]: e.target.checked })} />
              <span>{t("mail." + k)}</span>
            </label>
          ))}
          {!aus && <button className="knopf voll">{t("verw.speichern")}</button>}
        </form>
      </section>
      <section className="panel">
        <h2>{t("mail.vorlagen")}</h2>
        <p className="klein-text">{t("mail.vorlagen_hinweis")}</p>
        <ul className="liste-schlicht">
          {m.vorlagen.map((v) => {
            const key = v.art + "/" + v.sprache;
            return (
              <li key={key}>
                <VorlageZeile
                  v={v}
                  offen={offen === key}
                  darf={!aus}
                  onOeffnen={() => setOffen(offen === key ? "" : key)}
                  onSpeichern={(betreff, text) =>
                    void ausfuehren(async () => {
                      await api("PUT", `/api/v1/mail/mandant/${mandant}/vorlagen/${v.art}/${v.sprache}`, { betreff, text });
                      await laden();
                    }, t("konto.gespeichert"))
                  }
                  onZuruecksetzen={() =>
                    void ausfuehren(async () => {
                      await api("DELETE", `/api/v1/mail/mandant/${mandant}/vorlagen/${v.art}/${v.sprache}`);
                      await laden();
                    }, t("konto.gespeichert"))
                  }
                />
              </li>
            );
          })}
        </ul>
      </section>
      {m.darf_aendern && (
        <section className="panel">
          <h2>{t("mail.ausgang")}</h2>
          {ausgang.length === 0 ? (
            <p className="leer">{t("mail.ausgang_leer")}</p>
          ) : (
            <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("mail.ausgang")}>
              <table className="daten">
                <thead>
                  <tr>
                    <th>{t("mail.spalte_zeit")}</th>
                    <th>{t("mail.spalte_an")}</th>
                    <th>{t("mail.spalte_betreff")}</th>
                    <th>{t("mail.spalte_zustand")}</th>
                  </tr>
                </thead>
                <tbody>
                  {ausgang.map((a, i) => (
                    <tr key={i}>
                      <td>{datum(a.erstellt_am, sprache)}</td>
                      <td>{a.an}</td>
                      <td>{a.betreff}</td>
                      <td>
                        <Zst form={a.zustand === "gesendet" ? "ok" : a.zustand === "wartet" ? "warn" : "krit"} text={t("mail.zustand_" + a.zustand)} />
                        {a.fehler && <small className="block">{a.fehler}</small>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
      {anzeige}
    </>
  );
}

function VorlageZeile(p: {
  v: Vorlage;
  offen: boolean;
  darf: boolean;
  onOeffnen: () => void;
  onSpeichern: (betreff: string, text: string) => void;
  onZuruecksetzen: () => void;
}) {
  const t = useT();
  const [betreff, setBetreff] = useState(p.v.betreff);
  const [text, setText] = useState(p.v.text);
  useEffect(() => {
    setBetreff(p.v.betreff);
    setText(p.v.text);
  }, [p.v.betreff, p.v.text]);
  return (
    <div className="vorlage">
      <button type="button" className="knopf-zeile" aria-expanded={p.offen} onClick={p.onOeffnen}>
        <strong>{t("mail.art_" + p.v.art.replace(".", "_"))}</strong>
        <span className="marke-art">{p.v.sprache.toUpperCase()}</span>
        {p.v.eigene && <span className="marke-art">{t("mail.eigene")}</span>}
      </button>
      {p.offen && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            p.onSpeichern(betreff, text);
          }}
        >
          <label className="feld">
            <span>{t("mail.betreff")}</span>
            <input value={betreff} disabled={!p.darf} onChange={(e) => setBetreff(e.target.value)} maxLength={200} />
          </label>
          <label className="feld">
            <span>{t("mail.text")}</span>
            <textarea rows={9} value={text} disabled={!p.darf} onChange={(e) => setText(e.target.value)} maxLength={8000} />
          </label>
          <p className="klein-text">
            {t("mail.platzhalter")} {p.v.platzhalter.map((x) => "{" + x + "}").join(" ")}
          </p>
          {p.darf && (
            <div className="reihe">
              <button className="knopf voll">{t("verw.speichern")}</button>
              {p.v.eigene && (
                <button type="button" className="knopf" onClick={p.onZuruecksetzen}>
                  {t("mail.zuruecksetzen")}
                </button>
              )}
            </div>
          )}
        </form>
      )}
    </div>
  );
}
