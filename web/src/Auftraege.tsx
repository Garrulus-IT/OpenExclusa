// SPDX-License-Identifier: AGPL-3.0-only

// Dienstleister-Aufträge (Mail an Dienstleister mit Abhak-Schritt) und
// Funktionspostfächer (Zugriff über eine AD-Gruppe). Kein Zugriff auf
// Exchange: Postfächer legt der Dienstleister an, OpenExclusa schaltet nur
// die Gruppe.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { datum, useT, useTexte } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import type { AdKonto } from "./Verzeichnis";
import { Zst } from "./Zustand";

interface Dienstleister {
  id: string;
  name: string;
  mail: string;
  bei_eintritt: string;
  bei_austritt: string;
  bei_wechsel: string;
  aktiv: boolean;
}

interface Postfach {
  id: string;
  name: string;
  adresse: string;
  gruppe_id: string;
  gruppe_dn: string;
}

interface Gruppe {
  id: string;
  dn: string;
  name: string;
}

const leer: Dienstleister = { id: "", name: "", mail: "", bei_eintritt: "", bei_austritt: "", bei_wechsel: "", aktiv: true };

/** Dienstleister und Funktionspostfächer pflegen (Verwaltung › Active Directory). */
export function DienstleisterVerwaltung({ mandant, admin }: { mandant: string; admin: boolean }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Dienstleister[]>([]);
  const [f, setF] = useState<Dienstleister>(leer);
  const [postfaecher, setPostfaecher] = useState<Postfach[]>([]);
  const [gruppen, setGruppen] = useState<Gruppe[]>([]);
  const [pf, setPf] = useState({ name: "", adresse: "", gruppe_id: "" });
  const laden = useCallback(async () => {
    const [d, p, g] = await Promise.all([
      api<{ dienstleister: Dienstleister[] }>("GET", `/api/v1/ad/${mandant}/dienstleister`),
      api<{ postfaecher: Postfach[] }>("GET", `/api/v1/ad/${mandant}/postfaecher`),
      api<{ gruppen: Gruppe[] }>("GET", `/api/v1/ad/${mandant}/gruppen`),
    ]);
    setListe(d.dienstleister);
    setPostfaecher(p.postfaecher);
    setGruppen(g.gruppen);
  }, [mandant]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  return (
    <>
      <section className="panel">
        <h2>{t("auftrag.dienstleister")}</h2>
        <p className="leise">{t("auftrag.dienstleister_text")}</p>
        {liste.length > 0 && (
          <ul className="liste-schlicht">
            {liste.map((d) => (
              <li key={d.id} className="reihe zwischen">
                <span>
                  <strong>{d.name}</strong> · <span className="mono">{d.mail}</span>
                  <small className="block leise">
                    {[d.bei_eintritt && t("auftrag.bei_eintritt") + ": " + d.bei_eintritt, d.bei_austritt && t("auftrag.bei_austritt") + ": " + d.bei_austritt,
                      d.bei_wechsel && t("auftrag.bei_wechsel") + ": " + d.bei_wechsel]
                      .filter(Boolean)
                      .join(" · ") || t("auftrag.nur_von_hand")}
                  </small>
                </span>
                {admin && (
                  <span className="reihe">
                    {!d.aktiv && <Zst form="aus" text={t("auftrag.inaktiv")} />}
                    <button type="button" className="klein" onClick={() => setF(d)}>
                      {t("ad.bearbeiten_kurz")}
                    </button>
                    <button
                      type="button"
                      className="klein"
                      onClick={() =>
                        fragen(t("auftrag.frage_weg", d.name), t("ad.entfernen"), () =>
                          ausfuehren(async () => {
                            await api("DELETE", `/api/v1/ad/${mandant}/dienstleister/${d.id}`);
                            await laden();
                          }),
                        )
                      }
                    >
                      {t("ad.entfernen")}
                    </button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {admin && (
          <form
            className="unterpanel formular"
            onSubmit={(e) => {
              e.preventDefault();
              void ausfuehren(async () => {
                await api(f.id ? "PUT" : "POST", `/api/v1/ad/${mandant}/dienstleister${f.id ? "/" + f.id : ""}`, f);
                setF(leer);
                await laden();
              }, t("konto.gespeichert"));
            }}
          >
            <h3>{f.id ? t("auftrag.bearbeiten", f.name) : t("auftrag.neu")}</h3>
            <div className="raster-2">
              <label className="feld">
                <span>{t("auftrag.name")}</span>
                <input value={f.name} maxLength={100} required onChange={(e) => setF({ ...f, name: e.target.value })} />
              </label>
              <label className="feld">
                <span>{t("auftrag.mail")}</span>
                <input type="email" value={f.mail} required onChange={(e) => setF({ ...f, mail: e.target.value })} />
              </label>
            </div>
            {(["bei_eintritt", "bei_austritt", "bei_wechsel"] as const).map((k) => (
              <label key={k} className="feld">
                <span>{t("auftrag.text_" + k)}</span>
                <input value={f[k]} maxLength={1000} onChange={(e) => setF({ ...f, [k]: e.target.value })} placeholder={t("auftrag.leer_kein")} />
              </label>
            ))}
            <label className="haken-feld">
              <input type="checkbox" checked={f.aktiv} onChange={(e) => setF({ ...f, aktiv: e.target.checked })} />
              <span>{t("auftrag.aktiv")}</span>
            </label>
            <div className="reihe">
              <button className="knopf voll">{t("verw.speichern")}</button>
              {f.id && (
                <button type="button" className="knopf" onClick={() => setF(leer)}>
                  {t("verw.abbrechen")}
                </button>
              )}
            </div>
          </form>
        )}
      </section>
      <section className="panel">
        <h2>{t("postfach.titel")}</h2>
        <p className="leise">{t("postfach.text")}</p>
        {postfaecher.length > 0 && (
          <ul className="liste-schlicht">
            {postfaecher.map((p) => (
              <li key={p.id} className="reihe zwischen">
                <span>
                  <strong>{p.name}</strong> · <span className="mono">{p.adresse}</span>
                  <small className="block leise">{t("postfach.gruppe", p.gruppe_dn)}</small>
                </span>
                {admin && (
                  <button
                    type="button"
                    className="klein"
                    onClick={() =>
                      fragen(t("postfach.frage_weg", p.name), t("ad.entfernen"), () =>
                        ausfuehren(async () => {
                          await api("DELETE", `/api/v1/ad/${mandant}/postfaecher/${p.id}`);
                          await laden();
                        }),
                      )
                    }
                  >
                    {t("ad.entfernen")}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {admin && (
          <form
            className="unterpanel formular"
            onSubmit={(e) => {
              e.preventDefault();
              void ausfuehren(async () => {
                await api("POST", `/api/v1/ad/${mandant}/postfaecher`, pf);
                setPf({ name: "", adresse: "", gruppe_id: "" });
                await laden();
              }, t("konto.gespeichert"));
            }}
          >
            <h3>{t("postfach.neu")}</h3>
            <div className="raster-2">
              <label className="feld">
                <span>{t("postfach.name")}</span>
                <input value={pf.name} maxLength={100} required onChange={(e) => setPf({ ...pf, name: e.target.value })} />
              </label>
              <label className="feld">
                <span>{t("postfach.adresse")}</span>
                <input type="email" value={pf.adresse} required onChange={(e) => setPf({ ...pf, adresse: e.target.value })} />
              </label>
            </div>
            <label className="feld">
              <span>{t("postfach.zugriffsgruppe")}</span>
              <select value={pf.gruppe_id} required onChange={(e) => setPf({ ...pf, gruppe_id: e.target.value })}>
                <option value="">{t("ad.gruppe_waehlen")}</option>
                {gruppen.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
            <div className="reihe">
              <button className="knopf voll">{t("postfach.anlegen")}</button>
            </div>
          </form>
        )}
      </section>
      {anzeige}
      {element}
    </>
  );
}

interface Auftrag {
  id: string;
  nummer: number;
  dienstleister: string;
  anlass: string;
  konto_id: string;
  konto: string;
  text: string;
  status: "offen" | "erledigt";
  von: string;
  erstellt_am: string;
}

/** Offene Aufträge an Dienstleister (Heute-Seite). */
export function OffeneAuftraege({ mandant, darf }: { mandant: string; darf: boolean }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [liste, setListe] = useState<Auftrag[]>([]);
  const [notiz, setNotiz] = useState<Record<string, string>>({});
  const laden = useCallback(async () => {
    setListe((await api<{ auftraege: Auftrag[] }>("GET", `/api/v1/ad/${mandant}/auftraege?status=offen`)).auftraege);
  }, [mandant]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  if (liste.length === 0) return null;
  return (
    <section className="panel">
      <h2>{t("auftrag.offen", liste.length)}</h2>
      <ul className="liste-schlicht">
        {liste.map((a) => (
          <li key={a.id} className="reihe zwischen">
            <span>
              <span className="leise mono">#{a.nummer}</span> <strong>{a.dienstleister}</strong> · {a.konto || "–"} · {a.text}
              <small className="block leise">
                {t("auftrag.anlass_" + a.anlass)} · {t("sicher.beantragt", a.von || "–", datum(a.erstellt_am, sprache))}
              </small>
            </span>
            {darf && (
              <span className="reihe">
                <input
                  aria-label={t("auftrag.notiz")}
                  placeholder={t("auftrag.notiz")}
                  maxLength={500}
                  value={notiz[a.id] ?? ""}
                  onChange={(e) => setNotiz({ ...notiz, [a.id]: e.target.value })}
                />
                <button
                  type="button"
                  className="klein"
                  onClick={() =>
                    ausfuehren(async () => {
                      await api("POST", `/api/v1/ad/${mandant}/auftraege/${a.id}/erledigt`, { notiz: notiz[a.id] ?? "" });
                      await laden();
                    }, t("auftrag.ok_erledigt"))
                  }
                >
                  {t("auftrag.erledigt")}
                </button>
              </span>
            )}
          </li>
        ))}
      </ul>
      {anzeige}
    </section>
  );
}

/** Zugriff eines Kontos auf Funktionspostfächer (Mitgliedschaft in der Gruppe). */
export function PostfachZugriff({ mandant, konto, darf, onGeaendert }: { mandant: string; konto: AdKonto; darf: boolean; onGeaendert: () => void }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [liste, setListe] = useState<Postfach[]>([]);
  useEffect(() => {
    api<{ postfaecher: Postfach[] }>("GET", `/api/v1/ad/${mandant}/postfaecher`)
      .then((r) => setListe(r.postfaecher))
      .catch(() => setListe([]));
  }, [mandant]);
  if (liste.length === 0) return null;
  const mitglied = (p: Postfach) => (konto.gruppen ?? []).some((g) => g.toLowerCase() === p.gruppe_dn.toLowerCase());
  return (
    <div>
      <h3>{t("postfach.zugriff")}</h3>
      <ul className="liste-schlicht">
        {liste.map((p) => (
          <li key={p.id}>
            <label className="haken-feld">
              <input
                type="checkbox"
                disabled={!darf}
                checked={mitglied(p)}
                onChange={(e) =>
                  ausfuehren(async () => {
                    const r = await api<{ bestaetigung?: string }>("POST", `/api/v1/ad/${mandant}/konten/${konto.id}/gruppen`, {
                      gruppe_id: p.gruppe_id,
                      aktion: e.target.checked ? "hinzu" : "weg",
                    });
                    if (r?.bestaetigung) return t("sicher.wartet");
                    onGeaendert();
                  })
                }
              />
              <span>
                {p.name} <span className="mono leise">{p.adresse}</span>
              </span>
            </label>
          </li>
        ))}
      </ul>
      {anzeige}
    </div>
  );
}
