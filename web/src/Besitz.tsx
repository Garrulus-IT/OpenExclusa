// SPDX-License-Identifier: AGPL-3.0-only

// Anfragen an die Besitzer einer Gruppe: was die angemeldete Person als
// Besitzer entscheidet und was sie selbst angefragt hat. Steht auf „Heute“
// und, für Leitungen ohne Zugriff aufs Verzeichnis, unter „Anträge“.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { rdn } from "./Verzeichnis";
import { Zst, type ZstForm } from "./Zustand";

interface Anfrage {
  id: string;
  sicht: "besitzer" | "eigen" | "it";
  gruppe_dn: string;
  konto_dn: string;
  anmeldename: string;
  daten: { bis?: string; grund?: string };
  status: "offen" | "genehmigt" | "erledigt" | "fehler" | "abgelehnt" | "zurueckgezogen" | "abgelaufen";
  beantragt_von: string;
  beantragt_am: string;
  entschieden_von?: string;
  ergebnis: { text?: string; fehler?: string };
  besitzer: string[];
}

const form: Record<Anfrage["status"], ZstForm> = {
  offen: "warn",
  genehmigt: "warn",
  erledigt: "ok",
  fehler: "krit",
  abgelehnt: "krit",
  zurueckgezogen: "aus",
  abgelaufen: "aus",
};

function Kopf({ a, t, sprache }: { a: Anfrage; t: T; sprache: string }) {
  return (
    <>
      <strong>{t("besitz.aufnahme", a.anmeldename || rdn(a.konto_dn), rdn(a.gruppe_dn))}</strong>
      <small className="block leise">
        {t("besitz.von_am", a.beantragt_von, datum(a.beantragt_am, sprache))}
        {a.daten.bis && " · " + t("besitz.bis", a.daten.bis)}
        {a.daten.grund && " · " + t("besitz.grund", a.daten.grund)}
      </small>
    </>
  );
}

export function BesitzAnfragen({ mandant, stand }: { mandant: string; stand?: number }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Anfrage[] | null>(null);
  const [text, setText] = useState<Record<string, string>>({});
  const laden = useCallback(async () => {
    setListe((await api<{ anfragen: Anfrage[] }>("GET", `/api/v1/besitz/${mandant}/anfragen`)).anfragen);
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setListe(null));
  }, [laden, stand]);
  if (!liste) return null;
  const offen = liste.filter((a) => a.sicht === "besitzer" && a.status === "offen");
  const eigen = liste.filter((a) => a.sicht === "eigen");
  if (offen.length === 0 && eigen.length === 0) return null;
  const entscheiden = (a: Anfrage, ja: boolean) =>
    ausfuehren(
      async () => {
        await api("POST", `/api/v1/besitz/${mandant}/anfragen/${a.id}/${ja ? "zustimmen" : "ablehnen"}`, { text: text[a.id] ?? "" });
        await laden();
      },
      ja ? t("besitz.ok_zugestimmt") : t("besitz.ok_abgelehnt"),
    ).then(() => laden().catch(() => undefined));
  return (
    <section className="panel" id="besitz">
      {offen.length > 0 && (
        <>
          <h2>{t("besitz.titel", offen.length)}</h2>
          <p className="leise">{t("besitz.text")}</p>
          <ul className="liste-schlicht besitz-liste">
            {offen.map((a) => (
              <li key={a.id}>
                <Kopf a={a} t={t} sprache={sprache} />
                <label className="feld">
                  <span>{t("besitz.notiz")}</span>
                  <input value={text[a.id] ?? ""} maxLength={500} onChange={(e) => setText({ ...text, [a.id]: e.target.value })} />
                </label>
                <div className="reihe">
                  <button
                    type="button"
                    className="knopf voll"
                    onClick={() => fragen(t("besitz.frage_zustimmen", a.anmeldename, rdn(a.gruppe_dn)), t("besitz.zustimmen"), () => void entscheiden(a, true))}
                  >
                    {t("besitz.zustimmen")}
                  </button>
                  <button type="button" className="knopf gefahr" onClick={() => void entscheiden(a, false)}>
                    {t("besitz.ablehnen")}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {eigen.length > 0 && (
        <>
          <h2>{t("besitz.meine")}</h2>
          <ul className="liste-schlicht besitz-liste">
            {eigen.map((a) => (
              <li key={a.id} className="reihe zwischen">
                <span>
                  <Kopf a={a} t={t} sprache={sprache} />
                  <small className="block leise">
                    {a.status === "offen" ? t("besitz.wartet_auf", a.besitzer.join(", ")) : a.entschieden_von ? t("besitz.entschieden_von", a.entschieden_von) : ""}
                    {a.ergebnis.text && " · „" + a.ergebnis.text + "“"}
                    {a.ergebnis.fehler && " · " + a.ergebnis.fehler}
                  </small>
                </span>
                <span className="reihe">
                  <Zst form={form[a.status]} text={t("besitz.status_" + a.status)} />
                  {a.status === "offen" && (
                    <button
                      type="button"
                      className="klein"
                      onClick={() =>
                        ausfuehren(async () => {
                          await api("POST", `/api/v1/besitz/${mandant}/anfragen/${a.id}/zurueckziehen`);
                          await laden();
                        }, t("besitz.ok_zurueckgezogen"))
                      }
                    >
                      {t("besitz.zurueckziehen")}
                    </button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
      {anzeige}
      {element}
    </section>
  );
}
