// SPDX-License-Identifier: AGPL-3.0-only

// Berechtigungsantrag für Bestandskonten über den Katalog: beantragen
// (Leitungen für Konten ihrer Einheiten, die IT für alle), zustimmen als
// Besitzer der Gruppe, entscheiden und ausführen durch Verwalter und Admins.
// Auf „Heute“ nur, was die angemeldete Person entscheidet.

import { useCallback, useEffect, useState } from "react";
import { KollegeWaehlen } from "./Antraege";
import { api, ApiError } from "./api";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { rdn } from "./Verzeichnis";
import { Zst, type ZstForm } from "./Zustand";

interface Rechteantrag {
  id: string;
  nummer: number;
  sicht: "eigen" | "besitzer" | "it";
  katalog_name: string;
  gruppe_dn: string;
  konto_dn: string;
  konto_name: string;
  anmeldename: string;
  grund: string;
  status: "besitzer" | "offen" | "genehmigt" | "erledigt" | "fehler" | "abgelehnt" | "zurueckgezogen";
  beantragt_von: string;
  beantragt_am: string;
  besitzer_von: string;
  besitzer_text: string;
  entschieden_von: string;
  antwort: string;
  fehler: string;
}

interface Angebot {
  id: string;
  herkunft: string;
  name: string;
  beschreibung?: string;
  einheit: string;
}

const form: Record<Rechteantrag["status"], ZstForm> = {
  besitzer: "warn",
  offen: "warn",
  genehmigt: "warn",
  erledigt: "ok",
  fehler: "krit",
  abgelehnt: "krit",
  zurueckgezogen: "aus",
};

function Kopf({ a, t, sprache }: { a: Rechteantrag; t: T; sprache: string }) {
  return (
    <>
      <strong>{t("rechte.zeile", a.katalog_name, a.konto_name || a.anmeldename)}</strong>{" "}
      <span className="leise">
        {a.anmeldename} · {rdn(a.gruppe_dn)}
      </span>
      <small className="block leise">
        {t("rechte.von_am", a.nummer, a.beantragt_von, datum(a.beantragt_am, sprache))}
        {a.grund && " · " + t("rechte.grund", a.grund)}
        {a.besitzer_von && " · " + t("rechte.besitzer_ok", a.besitzer_von) + (a.besitzer_text ? " („" + a.besitzer_text + "“)" : "")}
      </small>
    </>
  );
}

function Formular({ mandant, onFertig }: { mandant: string; onFertig: () => void }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [angebot, setAngebot] = useState<Angebot[] | null>(null);
  const [konto, setKonto] = useState<{ id: string; login: string; name: string }>({ id: "", login: "", name: "" });
  const [wahl, setWahl] = useState<string[]>([]);
  const [grund, setGrund] = useState("");
  useEffect(() => {
    api<{ angebot: Angebot[] }>("GET", `/api/v1/antraege/${mandant}/angebot`)
      .then((r) => setAngebot(r.angebot.filter((e) => e.herkunft === "katalog")))
      .catch(() => setAngebot([]));
  }, [mandant]);
  if (!angebot) return null;
  if (angebot.length === 0) return <p className="leise">{t("rechte.kein_angebot")}</p>;
  const senden = () =>
    ausfuehren(async () => {
      const r = await api<{ antraege: string[]; schon_mitglied: string[] }>("POST", `/api/v1/rechte/${mandant}`, { konto_id: konto.id, katalog: wahl, grund });
      setWahl([]);
      setGrund("");
      onFertig();
      return (
        t("rechte.ok_gestellt", r.antraege.length) + (r.schon_mitglied.length ? " " + t("rechte.schon_mitglied", r.schon_mitglied.join(", ")) : "")
      );
    });
  return (
    <form
      className="rechte-formular"
      onSubmit={(e) => {
        e.preventDefault();
        void senden();
      }}
    >
      <label className="feld">
        <span>{t("rechte.konto")}</span>
        <KollegeWaehlen
          mandant={mandant}
          wert={konto.login}
          name={konto.name}
          listeId="rechte-konten"
          label={t("rechte.konto")}
          onWahl={(login, name, id) => setKonto({ id: id ?? "", login, name })}
        />
      </label>
      <fieldset className="feld">
        <legend>{t("rechte.berechtigungen")}</legend>
        {angebot.map((e) => (
          <label key={e.id} className="haken-feld">
            <input
              type="checkbox"
              checked={wahl.includes(e.id)}
              onChange={(x) => setWahl(x.target.checked ? [...wahl, e.id] : wahl.filter((y) => y !== e.id))}
            />
            <span>
              {e.name}
              <small className="block leise">{[e.beschreibung, rdn(e.einheit)].filter(Boolean).join(" · ")}</small>
            </span>
          </label>
        ))}
      </fieldset>
      <label className="feld">
        <span>{t("rechte.grund_feld")}</span>
        <input value={grund} maxLength={500} onChange={(e) => setGrund(e.target.value)} />
      </label>
      <button className="knopf voll" disabled={!konto.id || wahl.length === 0}>
        {t("rechte.stellen")}
      </button>
      {anzeige}
    </form>
  );
}

/** Berechtigungsanträge: auf „Anträge“ mit Formular und eigener Liste, auf „Heute“ (heute) nur Entscheidungen. */
export function Rechteantraege({ mandant, heute }: { mandant: string; heute?: boolean }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Rechteantrag[] | null>(null);
  const [text, setText] = useState<Record<string, string>>({});
  const [neu, setNeu] = useState(false);
  const laden = useCallback(async () => {
    setListe((await api<{ antraege: Rechteantrag[] }>("GET", `/api/v1/rechte/${mandant}`)).antraege);
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setListe(null));
  }, [laden]);
  if (!liste) return null;
  const besitzer = liste.filter((a) => a.sicht === "besitzer" && a.status === "besitzer");
  const it = liste.filter((a) => a.sicht === "it" && a.status === "offen");
  const eigen = liste.filter((a) => a.sicht === "eigen");
  if (heute && besitzer.length === 0 && it.length === 0) return null;
  // Auf „Heute“ steht jede Liste als eigener Abschnitt (h2), unter „Anträge“ unter der Überschrift (h3).
  const H = heute ? "h2" : "h3";
  const rufe = (pfad: string, body: unknown, ok: string) =>
    ausfuehren(async () => {
      const r = await api<{ status?: string; fehler?: string }>("POST", `/api/v1/rechte/${mandant}/${pfad}`, body);
      await laden();
      if (r.status === "fehler") throw new ApiError(200, t("rechte.fehlgeschlagen", r.fehler ?? ""));
      return ok;
    });
  const notiz = (a: Rechteantrag) => (
    <label className="feld">
      <span>{t("rechte.notiz")}</span>
      <input value={text[a.id] ?? ""} maxLength={500} onChange={(e) => setText({ ...text, [a.id]: e.target.value })} />
    </label>
  );
  return (
    <section className="panel" id={heute ? "rechte-heute" : "rechte"}>
      {!heute && (
        <div className="kopfzeile">
          <h2>{t("rechte.titel")}</h2>
          <button type="button" className="knopf" aria-expanded={neu} onClick={() => setNeu(!neu)}>
            {t("rechte.neu")}
          </button>
        </div>
      )}
      {!heute && <p className="leise">{t("rechte.text")}</p>}
      {!heute && neu && <Formular mandant={mandant} onFertig={() => void laden()} />}
      {besitzer.length > 0 && (
        <>
          <H>{t("rechte.titel_besitzer", besitzer.length)}</H>
          <ul className="liste-schlicht besitz-liste">
            {besitzer.map((a) => (
              <li key={a.id}>
                <Kopf a={a} t={t} sprache={sprache} />
                {notiz(a)}
                <div className="reihe">
                  <button type="button" className="knopf voll" onClick={() => void rufe(a.id + "/besitzer", { ja: true, text: text[a.id] ?? "" }, t("rechte.ok_besitzer"))}>
                    {t("rechte.zustimmen")}
                  </button>
                  <button type="button" className="knopf gefahr" onClick={() => void rufe(a.id + "/besitzer", { ja: false, text: text[a.id] ?? "" }, t("rechte.ok_abgelehnt"))}>
                    {t("rechte.ablehnen")}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {it.length > 0 && (
        <>
          <H>{t("rechte.titel_it", it.length)}</H>
          <ul className="liste-schlicht besitz-liste">
            {it.map((a) => (
              <li key={a.id}>
                <Kopf a={a} t={t} sprache={sprache} />
                {notiz(a)}
                <div className="reihe">
                  <button
                    type="button"
                    className="knopf voll"
                    onClick={() =>
                      fragen(t("rechte.frage_ausfuehren", a.konto_name || a.anmeldename, rdn(a.gruppe_dn)), t("rechte.ausfuehren"), () =>
                        void rufe(a.id + "/entscheiden", { ja: true, text: text[a.id] ?? "" }, t("rechte.ok_erledigt")),
                      )
                    }
                  >
                    {t("rechte.ausfuehren")}
                  </button>
                  <button type="button" className="knopf gefahr" onClick={() => void rufe(a.id + "/entscheiden", { ja: false, text: text[a.id] ?? "" }, t("rechte.ok_abgelehnt"))}>
                    {t("rechte.ablehnen")}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {!heute && eigen.length > 0 && (
        <>
          <h3>{t("rechte.meine")}</h3>
          <ul className="liste-schlicht besitz-liste">
            {eigen.map((a) => (
              <li key={a.id} className="reihe zwischen">
                <span>
                  <Kopf a={a} t={t} sprache={sprache} />
                  {(a.antwort || a.fehler) && (
                    <small className="block leise">
                      {a.entschieden_von && t("rechte.entschieden_von", a.entschieden_von)}
                      {a.antwort && " · „" + a.antwort + "“"}
                      {a.fehler && " · " + a.fehler}
                    </small>
                  )}
                </span>
                <span className="reihe">
                  <Zst form={form[a.status]} text={t("rechte.status_" + a.status)} />
                  {(a.status === "besitzer" || a.status === "offen") && (
                    <button type="button" className="klein" onClick={() => void rufe(a.id + "/zurueckziehen", {}, t("rechte.ok_zurueckgezogen"))}>
                      {t("rechte.zurueckziehen")}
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
