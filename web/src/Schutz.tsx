// SPDX-License-Identifier: AGPL-3.0-only

// Verwaltung › Active Directory › Schutz: die Schutzliste der Anbindung
// (Gruppen, Konten, Organisationseinheiten, die OpenExclusa nicht anfasst)
// mit Suche im Verzeichnis. Alle Texte kommen aus dem Katalog.

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { api } from "./api";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";

interface Eintrag {
  id: string;
  art: "gruppe" | "konto" | "ou";
  objekt_id: string;
  name: string;
  grund: string;
  geerbt: boolean;
  seit: string;
  dn?: string;
  gefunden: boolean;
}

interface Objekt {
  id: string;
  dn: string;
  name: string;
  art: "gruppe" | "konto" | "ou";
}

interface Merkmal {
  schluessel: string;
  treffer: number;
  mehr: boolean;
  zustand: "ok" | "ungeprueft";
  hinweis?: string;
}

interface Antwort {
  eintraege: Eintrag[];
  verbunden: boolean;
  darf_aendern: boolean;
  merkmale?: Merkmal[];
}

/** Lesbarer Ort eines Objekts: die OUs von oben nach unten. */
function ort(dn: string): string {
  const teile: string[] = [];
  for (const p of dn.split(/,(?=[A-Za-z]+=)/).slice(1)) {
    const m = /^(OU|CN)=(.*)$/i.exec(p.trim());
    if (m) teile.unshift((m[2] ?? "").replace(/\\(.)/g, "$1"));
  }
  return teile.join(" › ");
}

/** Art eines Eintrags: Zeichen und Wort, nie nur Farbe. */
export function SchutzArt({ art, t }: { art: string; t: T }): ReactNode {
  return (
    <span className="zst schutz-art">
      <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
        {art === "gruppe" && (
          <>
            <circle cx="4" cy="4" r="2.1" />
            <circle cx="8.6" cy="4.6" r="1.7" />
            <path d="M0.6 11c0-2.4 1.5-3.8 3.4-3.8s3.4 1.4 3.4 3.8z" />
            <path d="M8.2 11c0-1.3-.3-2.3-.9-3.1 2.2-.4 4.1.7 4.1 3.1z" />
          </>
        )}
        {art === "konto" && (
          <>
            <circle cx="6" cy="3.8" r="2.4" />
            <path d="M1.4 11.2c0-2.8 2-4.2 4.6-4.2s4.6 1.4 4.6 4.2z" />
          </>
        )}
        {art === "ou" && <path d="M1 2.5h3.6l1.2 1.4H11v6.6H1z" />}
      </svg>
      {t("schutz.art_" + art)}
    </span>
  );
}

export function SchutzEinstellungen({ mandant }: { mandant: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [daten, setDaten] = useState<Antwort | null>(null);
  const [q, setQ] = useState("");
  const [treffer, setTreffer] = useState<Objekt[] | null>(null);
  const [wahl, setWahl] = useState<Objekt | null>(null);
  const [grund, setGrund] = useState("");
  const laden = useCallback(async () => {
    setDaten(await api<Antwort>("GET", `/api/v1/ad/${mandant}/schutz`));
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setDaten(null));
  }, [laden]);
  if (!daten) return null;
  const schon = new Set(daten.eintraege.map((e) => e.objekt_id));
  return (
    <section className="panel" id="schutz">
      <h2>{t("schutz.titel")}</h2>
      <p className="leise">{t("schutz.text")}</p>

      <h3>{t("schutz.liste", daten.eintraege.length)}</h3>
      {daten.eintraege.length === 0 ? (
        <p className="hinweis-text">{t("schutz.leer")}</p>
      ) : (
        <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("schutz.liste", daten.eintraege.length)}>
          <table className="daten schutz-tabelle">
            <thead>
              <tr>
                <th>{t("schutz.art")}</th>
                <th>{t("schutz.objekt")}</th>
                <th>{t("schutz.grund")}</th>
                <th>{t("schutz.seit")}</th>
                <th>{t("verw.aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {daten.eintraege.map((e) => (
                <tr key={e.id}>
                  <td>
                    <SchutzArt art={e.art} t={t} />
                  </td>
                  <td>
                    <strong>{e.name}</strong>
                    {e.dn && ort(e.dn) && <small className="block leise">{ort(e.dn)}</small>}
                    {daten.verbunden && !e.gefunden && <span className="marke-art">{t("schutz.fehlt")}</span>}
                  </td>
                  <td>{e.grund || "–"}</td>
                  <td>{datum(e.seit, sprache)}</td>
                  <td>
                    {e.geerbt ? (
                      <span className="leise">{t("schutz.geerbt")}</span>
                    ) : daten.darf_aendern ? (
                      <button
                        className="klein"
                        onClick={() =>
                          fragen(t("schutz.frage_weg", e.name), t("ad.entfernen"), () =>
                            ausfuehren(async () => {
                              await api("DELETE", `/api/v1/ad/${mandant}/schutz/${e.id}`);
                              await laden();
                            }, t("schutz.entfernt")),
                          )
                        }
                      >
                        {t("ad.entfernen")}
                      </button>
                    ) : (
                      "–"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {daten.darf_aendern && (
        <div className="unterpanel formular">
          <h3>{t("schutz.neu")}</h3>
          <form
            className="schutz-suche"
            role="search"
            onSubmit={(e) => {
              e.preventDefault();
              setWahl(null);
              void ausfuehren(async () => {
                const r = await api<{ objekte: Objekt[] }>("GET", `/api/v1/ad/${mandant}/schutz/suche?q=${encodeURIComponent(q.trim())}`);
                setTreffer(r.objekte);
              });
            }}
          >
            <label className="feld">
              <span>{t("schutz.suche")}</span>
              <input value={q} maxLength={64} minLength={2} required onChange={(e) => setQ(e.target.value)} />
              <small className="leise">{t("schutz.suche_hinweis")}</small>
            </label>
            <button className="knopf">{t("schutz.suchen")}</button>
          </form>
          {treffer && treffer.length === 0 && <p className="leise">{t("schutz.keine_treffer")}</p>}
          {treffer && treffer.length > 0 && !wahl && (
            <ul className="treffer schutz-treffer" aria-label={t("schutz.treffer")}>
              {treffer.map((o) => (
                <li key={o.id}>
                  <button type="button" disabled={schon.has(o.id)} onClick={() => (setWahl(o), setGrund(""))}>
                    <SchutzArt art={o.art} t={t} />
                    <strong>{o.name}</strong>
                    <small>{schon.has(o.id) ? t("schutz.schon") : ort(o.dn) || o.dn}</small>
                  </button>
                </li>
              ))}
            </ul>
          )}
          {wahl && (
            <form
              className="schutz-eintragen"
              onSubmit={(e) => {
                e.preventDefault();
                void ausfuehren(async () => {
                  await api("POST", `/api/v1/ad/${mandant}/schutz`, { objekt_id: wahl.id, grund: grund.trim() });
                  setWahl(null);
                  setTreffer(null);
                  setQ("");
                  await laden();
                }, t("schutz.eingetragen"));
              }}
            >
              <p className="schutz-wahl">
                <SchutzArt art={wahl.art} t={t} />
                <strong>{wahl.name}</strong>
                <small className="block leise">{ort(wahl.dn) || wahl.dn}</small>
              </p>
              <p className="leise">{t("schutz.wirkung_" + wahl.art)}</p>
              <label className="feld">
                <span>{t("schutz.grund")}</span>
                <input value={grund} maxLength={300} onChange={(e) => setGrund(e.target.value)} />
                <small className="leise">{t("schutz.grund_hinweis")}</small>
              </label>
              <div className="reihe">
                <button className="knopf voll">{t("schutz.eintragen")}</button>
                <button type="button" className="knopf" onClick={() => setWahl(null)}>
                  {t("verw.abbrechen")}
                </button>
              </div>
            </form>
          )}
        </div>
      )}
      {anzeige}

      <h3>{t("schutz.selbst")}</h3>
      <p className="leise">{t("schutz.selbst_text")}</p>
      {daten.merkmale ? (
        <ul className="pruef-liste merkmal-liste">
          {daten.merkmale.map((m) => (
            <li key={m.schluessel} className={m.zustand === "ok" ? "" : "pruef-ungeprueft"}>
              {m.zustand === "ok" ? (
                <span className="merkmal-zahl">
                  {m.mehr ? t("schutz.treffer_mehr", m.treffer) : m.treffer === 1 ? t("schutz.treffer_1") : t("schutz.treffer_n", m.treffer)}
                </span>
              ) : (
                <span className="zst">
                  <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
                    <rect x="1.5" y="1.5" width="9" height="9" fill="none" strokeDasharray="2 1.5" strokeWidth="1.4" />
                  </svg>
                  {t("ad.pruef_ungeprueft")}
                </span>
              )}
              <span>
                <strong>{t("schutz.m_" + m.schluessel)}</strong>
                <span className="hinweis-zeile">{t("schutz.m_" + m.schluessel + "_text")}</span>
                {m.zustand !== "ok" && <span className="hinweis-zeile">{t("schutz.m_ungeprueft", m.hinweis ?? "")}</span>}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="hinweis-text">{t("schutz.selbst_ohne")}</p>
      )}
      <p className="leise">{t("schutz.grenzen")}</p>
      {element}
    </section>
  );
}

/** Mail-Domänen der Anbindung und die UPN-Endungen, die das Verzeichnis kennt. */
export function MailDomaenen({ mandant, verbunden }: { mandant: string; verbunden: boolean }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [daten, setDaten] = useState<{ domaenen: string[]; darf_aendern: boolean } | null>(null);
  const [endungen, setEndungen] = useState<string[] | null>(null);
  const [neu, setNeu] = useState("");
  const laden = useCallback(async () => {
    setDaten(await api("GET", `/api/v1/ad/${mandant}/mail-domaenen`));
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setDaten(null));
  }, [laden]);
  useEffect(() => {
    if (!verbunden) return;
    api<{ endungen: string[] }>("GET", `/api/v1/ad/${mandant}/upn-endungen`)
      .then((r) => setEndungen(r.endungen))
      .catch(() => setEndungen(null));
  }, [mandant, verbunden]);
  if (!daten) return null;
  const speichern = (liste: string[], ok: string) =>
    ausfuehren(async () => {
      await api("PUT", `/api/v1/ad/${mandant}/mail-domaenen`, { domaenen: liste });
      setNeu("");
      await laden();
    }, ok);
  return (
    <section className="panel" id="adressen">
      <h2>{t("adressen.titel")}</h2>
      <p className="leise">{t("adressen.text")}</p>
      <h3>{t("adressen.mail", daten.domaenen.length)}</h3>
      {daten.domaenen.length === 0 ? (
        <p className="hinweis-text">{t("adressen.mail_leer")}</p>
      ) : (
        <ul className="domaenen-liste">
          {daten.domaenen.map((d) => (
            <li key={d}>
              <span className="mono">@{d}</span>
              {daten.darf_aendern && (
                <button
                  className="klein"
                  aria-label={t("adressen.mail_weg_name", d)}
                  onClick={() =>
                    fragen(t("adressen.mail_frage_weg", d), t("ad.entfernen"), () =>
                      void speichern(
                        daten.domaenen.filter((x) => x !== d),
                        t("adressen.mail_entfernt"),
                      ),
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
      {daten.darf_aendern && (
        <form
          className="schutz-suche"
          onSubmit={(e) => {
            e.preventDefault();
            void speichern([...daten.domaenen, neu], t("adressen.mail_eingetragen"));
          }}
        >
          <label className="feld">
            <span>{t("adressen.mail_neu")}</span>
            <input value={neu} maxLength={253} required placeholder="firma.example" onChange={(e) => setNeu(e.target.value)} />
            <small className="leise">{t("adressen.mail_hinweis")}</small>
          </label>
          <button className="knopf">{t("adressen.mail_eintragen")}</button>
        </form>
      )}
      {anzeige}
      <h3>{t("adressen.upn")}</h3>
      <p className="leise">{t("adressen.upn_text")}</p>
      {endungen ? (
        <ul className="domaenen-liste">
          {endungen.map((d) => (
            <li key={d}>
              <span className="mono">@{d}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="hinweis-text">{t("adressen.upn_ohne")}</p>
      )}
      {element}
    </section>
  );
}
