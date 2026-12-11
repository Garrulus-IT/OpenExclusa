// SPDX-License-Identifier: AGPL-3.0-only

// Rezertifizierung durch die Leitung: Leitungen bestätigen, ob die Personen
// ihrer Einheit ihre Gruppen noch brauchen (auf „Heute“ und unter „Anträge“);
// Admins starten Runden, Verwalter und Admins führen Entfernungen aus
// (Verwaltung › Active Directory).

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { useT, useTexte } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { tagText } from "./Vorgang";
import { rdn, type Freigabe } from "./Verzeichnis";
import { Zst } from "./Zustand";

interface Runde {
  id: string;
  titel: string;
  frist: string;
  status: "offen" | "abgeschlossen";
  erstellt_am: string;
  daten?: {
    konten?: number;
    mitgliedschaften?: number;
    ohne_leitung?: number;
    geschuetzt?: number;
    gekuerzt?: boolean;
    behalten?: number;
    entfernen?: number;
    offen?: number;
    entfernt?: number;
  };
  leitungen?: Stand[];
  uneinig?: number;
}

interface Stand {
  id: string;
  name: string;
  gesamt: number;
  behalten: number;
  entfernen: number;
  offen: number;
  entfernt: number;
  fehler: number;
}

interface Posten {
  id: string;
  runde_id: string;
  konto_dn: string;
  konto_name: string;
  anmeldename: string;
  gruppe_dn: string;
  entscheidung: "behalten" | "entfernen" | null;
  ausfuehrung: "entfernt" | "schon_weg" | "fehler" | null;
}

function Entscheidung({ p }: { p: Posten }) {
  const t = useT();
  if (p.ausfuehrung === "entfernt" || p.ausfuehrung === "schon_weg") return <Zst form="aus" text={t("rezert.zst_entfernt")} />;
  if (p.entscheidung === "behalten") return <Zst form="ok" text={t("rezert.zst_behalten")} />;
  if (p.entscheidung === "entfernen") return <Zst form="warn" text={t("rezert.zst_entfernen")} />;
  return <Zst form="aus" text={t("rezert.zst_offen")} />;
}

/** Die offenen Runden der angemeldeten Leitung. */
export function RezertLeitung({ mandant }: { mandant: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [d, setD] = useState<{ runden: Runde[]; posten: Posten[] } | null>(null);
  const laden = useCallback(async () => {
    setD(await api<{ runden: Runde[]; posten: Posten[] }>("GET", `/api/v1/rezert/${mandant}`));
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setD(null));
  }, [laden]);
  if (!d || d.runden.length === 0) return null;
  const setzen = (ids: string[], entscheidung: "behalten" | "entfernen", ok: string) =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/rezert/${mandant}/entscheiden`, { posten: ids, entscheidung });
      await laden();
    }, ok);
  return (
    <section className="panel" id="rezert">
      {d.runden.map((r) => {
        const posten = d.posten.filter((p) => p.runde_id === r.id);
        const offen = posten.filter((p) => !p.entscheidung && !p.ausfuehrung);
        const konten = new Map<string, Posten[]>();
        for (const p of posten) konten.set(p.konto_dn, [...(konten.get(p.konto_dn) ?? []), p]);
        return (
          <div key={r.id} className="rezert-runde">
            <div className="kopfzeile">
              <h2>{t("rezert.titel_leitung", r.titel)}</h2>
              {offen.length > 0 && (
                <button type="button" className="knopf" onClick={() => void setzen(offen.map((p) => p.id), "behalten", t("rezert.ok_alle_behalten", offen.length))}>
                  {t("rezert.alle_behalten", offen.length)}
                </button>
              )}
            </div>
            <p className="leise">{t("rezert.text_leitung", tagText(r.frist, sprache), offen.length, posten.length)}</p>
            <ul className="liste-schlicht rezert-liste">
              {[...konten.entries()].map(([dn, ps]) => (
                <li key={dn}>
                  <strong>{ps[0]?.konto_name}</strong> <span className="leise">{ps[0]?.anmeldename}</span>
                  <ul className="liste-schlicht">
                    {ps.map((p) => (
                      <li key={p.id} className="reihe zwischen">
                        <span>{rdn(p.gruppe_dn)}</span>
                        <span className="reihe">
                          <Entscheidung p={p} />
                          {!p.ausfuehrung && (
                            <>
                              <button
                                type="button"
                                className="klein"
                                aria-pressed={p.entscheidung === "behalten"}
                                aria-label={t("rezert.behalten_fuer", rdn(p.gruppe_dn), p.konto_name)}
                                onClick={() => void setzen([p.id], "behalten", t("rezert.ok_behalten"))}
                              >
                                {t("rezert.behalten")}
                              </button>
                              <button
                                type="button"
                                className="klein gefahr"
                                aria-pressed={p.entscheidung === "entfernen"}
                                aria-label={t("rezert.entfernen_fuer", rdn(p.gruppe_dn), p.konto_name)}
                                onClick={() => void setzen([p.id], "entfernen", t("rezert.ok_entfernen"))}
                              >
                                {t("rezert.entfernen")}
                              </button>
                            </>
                          )}
                        </span>
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
      {anzeige}
    </section>
  );
}

/** Runden starten, verfolgen, ausführen und abschließen. Auf „Heute“ (heute)
 *  nur laufende Runden, ohne Startformular: dort führen auch Verwalter aus. */
export function RezertVerwaltung({ mandant, admin, freigaben, heute }: { mandant: string; admin: boolean; freigaben: Freigabe[]; heute?: boolean }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [runden, setRunden] = useState<Runde[] | null>(null);
  const in14 = new Date(Date.now() + 14 * 864e5).toISOString().slice(0, 10);
  const [neu, setNeu] = useState({ titel: "", frist: in14, ous: [] as string[] });
  const laden = useCallback(async () => {
    setRunden((await api<{ runden: Runde[] }>("GET", `/api/v1/ad/${mandant}/rezert`)).runden);
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setRunden(null));
  }, [laden]);
  if (!runden) return null;
  const liste = heute ? runden.filter((r) => r.status === "offen") : runden;
  if (heute && liste.length === 0) return null;
  const schreiben = freigaben.filter((f) => f.gefunden && f.modus === "schreiben");
  const starten = () =>
    ausfuehren(async () => {
      const r = await api<{ daten: Runde["daten"] }>("POST", `/api/v1/ad/${mandant}/rezert`, { titel: neu.titel, frist: neu.frist, ou_ids: neu.ous });
      setNeu({ titel: "", frist: in14, ous: [] });
      await laden();
      return t("rezert.ok_gestartet", r.daten?.mitgliedschaften ?? 0, r.daten?.konten ?? 0);
    });
  const ausfuehrenRunde = (r: Runde) =>
    ausfuehren(async () => {
      const e = await api<{ ergebnis: { entfernt: number; schon_weg: number; fehler: number }; weitere: boolean }>(
        "POST",
        `/api/v1/ad/${mandant}/rezert/${r.id}/ausfuehren`,
      );
      await laden();
      return t("rezert.ok_ausgefuehrt", e.ergebnis.entfernt, e.ergebnis.schon_weg, e.ergebnis.fehler) + (e.weitere ? " " + t("rezert.weitere") : "");
    });
  const abschliessen = (r: Runde) =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/ad/${mandant}/rezert/${r.id}/abschliessen`);
      await laden();
    }, t("rezert.ok_abgeschlossen"));
  return (
    <section className="panel" id={heute ? "rezert-heute" : "rezertifizierung"}>
      <h2>{t("rezert.titel")}</h2>
      {!heute && <p className="leise">{t("rezert.text")}</p>}
      {admin && !heute && (
        <form
          className="rezert-start"
          onSubmit={(e) => {
            e.preventDefault();
            void starten();
          }}
        >
          <div className="reihe">
            <label className="feld">
              <span>{t("rezert.feld_titel")}</span>
              <input required maxLength={120} value={neu.titel} onChange={(e) => setNeu({ ...neu, titel: e.target.value })} />
            </label>
            <label className="feld">
              <span>{t("rezert.feld_frist")}</span>
              <input type="date" required value={neu.frist} onChange={(e) => setNeu({ ...neu, frist: e.target.value })} />
            </label>
          </div>
          {schreiben.length > 1 && (
            <fieldset className="feld">
              <legend>{t("rezert.feld_bereich")}</legend>
              {schreiben.map((f) => (
                <label key={f.ou_id} className="haken-feld">
                  <input
                    type="checkbox"
                    checked={neu.ous.includes(f.ou_id)}
                    onChange={(e) => setNeu({ ...neu, ous: e.target.checked ? [...neu.ous, f.ou_id] : neu.ous.filter((x) => x !== f.ou_id) })}
                  />
                  <span>{f.dn}</span>
                </label>
              ))}
              <small className="leise">{t("rezert.bereich_hinweis")}</small>
            </fieldset>
          )}
          <button className="knopf voll">{t("rezert.starten")}</button>
        </form>
      )}
      {liste.length === 0 ? (
        <p className="leise">{t("rezert.keine")}</p>
      ) : (
        liste.map((r) => {
          const summe = (k: keyof Stand) => (r.leitungen ?? []).reduce((s, l) => s + (l[k] as number), 0);
          const auszufuehren = summe("entfernen") - summe("entfernt") - (r.uneinig ?? 0);
          return (
            <div key={r.id} className="rezert-runde">
              <div className="kopfzeile">
                <h3>{r.titel}</h3>
                <Zst form={r.status === "offen" ? "warn" : "ok"} text={t("rezert.status_" + r.status)} />
              </div>
              <p className="leise">
                {t("rezert.zeile", tagText(r.frist, sprache), r.daten?.konten ?? 0, r.daten?.mitgliedschaften ?? 0)}
                {!!r.daten?.ohne_leitung && " · " + t("rezert.ohne_leitung", r.daten.ohne_leitung)}
                {r.daten?.gekuerzt && " · " + t("rezert.gekuerzt")}
              </p>
              {r.leitungen && r.leitungen.length > 0 && (
                <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("rezert.stand", r.titel)}>
                  <table className="daten">
                    <thead>
                      <tr>
                        <th>{t("rezert.leitung")}</th>
                        <th>{t("rezert.zst_offen")}</th>
                        <th>{t("rezert.zst_behalten")}</th>
                        <th>{t("rezert.zst_entfernen")}</th>
                        <th>{t("rezert.zst_entfernt")}</th>
                        <th>{t("rezert.fehler")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {r.leitungen.map((l) => (
                        <tr key={l.id}>
                          <td>{l.name}</td>
                          <td>{l.offen}</td>
                          <td>{l.behalten}</td>
                          <td>{l.entfernen}</td>
                          <td>{l.entfernt}</td>
                          <td>{l.fehler > 0 ? <Zst form="krit" text={String(l.fehler)} /> : 0}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {!!r.uneinig && (
                <p className="meldung warnung">
                  <Zst form="warn" text={t("rezert.uneinig", r.uneinig)} />
                </p>
              )}
              {r.status === "offen" && (
                <div className="reihe">
                  {auszufuehren > 0 && (
                    <button
                      type="button"
                      className="knopf gefahr"
                      onClick={() => fragen(t("rezert.frage_ausfuehren", auszufuehren, r.titel), t("rezert.ausfuehren"), () => void ausfuehrenRunde(r))}
                    >
                      {t("rezert.ausfuehren_n", auszufuehren)}
                    </button>
                  )}
                  {admin && (
                    <button type="button" className="knopf" onClick={() => fragen(t("rezert.frage_abschliessen", r.titel), t("rezert.abschliessen"), () => void abschliessen(r))}>
                      {t("rezert.abschliessen")}
                    </button>
                  )}
                </div>
              )}
              {r.status === "abgeschlossen" && r.daten && (
                <p className="leise">{t("rezert.ergebnis", r.daten.behalten ?? 0, r.daten.entfernt ?? 0, r.daten.offen ?? 0)}</p>
              )}
            </div>
          );
        })
      )}
      {anzeige}
      {element}
    </section>
  );
}
