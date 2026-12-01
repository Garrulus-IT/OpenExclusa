// SPDX-License-Identifier: AGPL-3.0-only

// Eine Einheit in der Organisation: wirksame Vorlage zum Stichtag (mit
// Herkunft je Eintrag) und Leitungen (wer für die Einheit Anträge stellt).

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { useT } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { ouPfad, type OU, type WirksameVorlage } from "./Verzeichnis";

interface Leitung {
  id: string;
  ou_id: string;
  dn: string;
  person_id: string;
  name: string;
  email: string;
  gueltig_ab: string;
  gueltig_bis: string | null;
  aktiv: boolean;
}

interface Person {
  id: string;
  name: string;
  email: string;
  rolle: string;
}

export function OUDetail(p: { mandant: string; ou: OU; stichtag: string; admin: boolean; schreiben: boolean }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [v, setV] = useState<WirksameVorlage | null>(null);
  const [leitungen, setLeitungen] = useState<Leitung[]>([]);
  const [personen, setPersonen] = useState<Person[]>([]);
  const [neu, setNeu] = useState({ person_id: "", gueltig_ab: "", gueltig_bis: "" });
  const laden = useCallback(async () => {
    const [w, l] = await Promise.all([
      api<WirksameVorlage>("GET", `/api/v1/ad/${p.mandant}/vorlagen/wirksam?ou_id=${p.ou.id}&stichtag=${p.stichtag}`),
      api<{ leitungen: Leitung[]; personen?: Person[] }>("GET", `/api/v1/ad/${p.mandant}/leitungen?stichtag=${p.stichtag}`),
    ]);
    setV(w);
    setLeitungen(l.leitungen);
    setPersonen(l.personen ?? []);
  }, [p.mandant, p.ou.id, p.stichtag]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden]);
  const hier = leitungen.filter((l) => {
    const a = p.ou.dn.toLowerCase();
    const b = l.dn.toLowerCase();
    return a === b || a.endsWith("," + b);
  });
  const herkunft = (dn: string) => (dn.toLowerCase() === p.ou.dn.toLowerCase() ? t("struktur.hier") : t("struktur.von", ouPfad(dn)));
  return (
    <aside className="unterpanel ou-detail" aria-label={p.ou.name}>
      <h3>{ouPfad(p.ou.dn)}</h3>
      <h4>{t("struktur.vorlage_am", p.stichtag)}</h4>
      {v && !v.vorhanden && <p className="leise">{t("struktur.keine_vorlage")}</p>}
      {v && v.vorhanden && (
        <dl className="herkunft-liste">
          {Object.entries(v.felder).map(([k, e]) => (
            <div key={k}>
              <dt>{t("ad." + k)}</dt>
              <dd>
                {e.wert} <small className="leise">· {herkunft(e.herkunft)}</small>
              </dd>
            </div>
          ))}
          <div>
            <dt>{t("ad.gruppen_kopf")}</dt>
            <dd>
              {v.gruppen.length === 0 && "–"}
              <ul className="liste-schlicht">
                {v.gruppen.map((g) => (
                  <li key={g.id}>
                    {g.name ?? g.id} <small className="leise">· {herkunft(g.herkunft)}</small>
                  </li>
                ))}
              </ul>
            </dd>
          </div>
          <div>
            <dt>{t("ad.vorgaben")}</dt>
            <dd>{[v.aktiv ? t("ad.sofort_aktiv") : t("struktur.deaktiviert_anlegen"), v.wechseln ? t("ad.wechseln") : ""].filter(Boolean).join(" · ")}</dd>
          </div>
        </dl>
      )}
      <h4>{t("struktur.leitungen")}</h4>
      <p className="leise">{t("struktur.leitungen_text")}</p>
      {hier.length === 0 ? (
        <p className="leise">{t("struktur.keine_leitung")}</p>
      ) : (
        <ul className="liste-schlicht">
          {hier.map((l) => (
            <li key={l.id} className="reihe zwischen">
              <span>
                <strong>{l.name || l.email || l.person_id}</strong>
                <small className="block leise">
                  {l.dn.toLowerCase() !== p.ou.dn.toLowerCase() && t("struktur.von", ouPfad(l.dn)) + " · "}
                  {l.gueltig_ab === "1970-01-01" ? t("struktur.seit_immer") : t("struktur.ab", l.gueltig_ab)}
                  {l.gueltig_bis && " " + t("struktur.bis", l.gueltig_bis)}
                  {!l.aktiv && " · " + t("struktur.nicht_aktiv")}
                </small>
              </span>
              {p.admin && (
                <button
                  type="button"
                  className="klein"
                  onClick={() =>
                    fragen(t("struktur.frage_leitung_weg", l.name || l.email), t("ad.entfernen"), () =>
                      ausfuehren(async () => {
                        await api("DELETE", `/api/v1/ad/${p.mandant}/leitungen/${l.id}`);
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
      {p.admin && p.schreiben && (
        <form
          className="formular"
          onSubmit={(e) => {
            e.preventDefault();
            void ausfuehren(async () => {
              await api("POST", `/api/v1/ad/${p.mandant}/leitungen`, { ou_id: p.ou.id, ...neu });
              setNeu({ person_id: "", gueltig_ab: "", gueltig_bis: "" });
              await laden();
            }, t("konto.gespeichert"));
          }}
        >
          <label className="feld">
            <span>{t("struktur.person")}</span>
            <select value={neu.person_id} required onChange={(e) => setNeu({ ...neu, person_id: e.target.value })}>
              <option value="">{t("struktur.person_waehlen")}</option>
              {personen.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name} ({x.email}, {t("konten.rolle_" + x.rolle)})
                </option>
              ))}
            </select>
          </label>
          <div className="raster-2">
            <label className="feld">
              <span>{t("ad.gueltig_ab")}</span>
              <input type="date" value={neu.gueltig_ab} onChange={(e) => setNeu({ ...neu, gueltig_ab: e.target.value })} />
            </label>
            <label className="feld">
              <span>{t("struktur.gueltig_bis")}</span>
              <input type="date" value={neu.gueltig_bis} onChange={(e) => setNeu({ ...neu, gueltig_bis: e.target.value })} />
            </label>
          </div>
          <div className="reihe">
            <button className="knopf voll">{t("struktur.leitung_neu")}</button>
          </div>
        </form>
      )}
      {anzeige}
      {element}
    </aside>
  );
}
