// SPDX-License-Identifier: AGPL-3.0-only

import { useState, type FormEvent } from "react";
import { api, ApiError, type Ich } from "./api";
import { CodeListe, ZweiFaktorEinrichten } from "./Anmeldung";
import { useT } from "./texte";
import { adresse } from "./basis";

export function Konto({ ich, onGeaendert }: { ich: Ich; onGeaendert: () => void }) {
  const t = useT();
  const [meldung, setMeldung] = useState("");
  const [fehler, setFehler] = useState("");
  const [alt, setAlt] = useState("");
  const [neu, setNeu] = useState("");
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [einrichten, setEinrichten] = useState(false);

  const ausfuehren = async (f: () => Promise<unknown>) => {
    setMeldung("");
    setFehler("");
    try {
      await f();
      setMeldung(t("konto.gespeichert"));
    } catch (e) {
      setFehler(e instanceof ApiError ? t("verw.fehler", e.message) : t("anmeldung.fehler"));
    }
  };

  const sprache = (s: string) =>
    ausfuehren(async () => {
      await api("PUT", "/api/v1/ich/sprache", { sprache: s });
      onGeaendert();
    });

  const passwort = (e: FormEvent) => {
    e.preventDefault();
    ausfuehren(async () => {
      await api("PUT", `/api/v1/benutzer/${ich.id}/passwort`, { passwort: neu, altes_passwort: alt });
      setAlt("");
      setNeu("");
      window.location.assign(adresse("/anmelden"));
    });
  };

  const neueCodes = (e: FormEvent) => {
    e.preventDefault();
    ausfuehren(async () => {
      const r = await api<{ wiederherstellungscodes: string[] }>("POST", "/api/v1/zwei-faktor/codes", { code: code.trim() });
      setCodes(r.wiederherstellungscodes);
      setCode("");
    });
  };

  const rollen = ich.mandanten.filter((m) => m.rolle);

  return (
    <div className="seite">

      <p>
        {ich.anzeigename} · {ich.email}
      </p>
      <section className="panel">
        <h2>{t("konto.meine_rollen")}</h2>
        {rollen.length === 0 ? (
          <p className="leise">{t("konto.keine_rolle")}</p>
        ) : (
          <ul className="liste">
            {rollen.map((m) => (
              <li key={m.id}>
                <span>{m.name}</span>
                <small>{t("konten.rolle_" + m.rolle)}</small>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="panel">
        <h2>{t("konto.sprache")}</h2>
        <div className="reihe">
          {(["de", "en"] as const).map((s) => (
            <button key={s} className={"knopf" + (ich.sprache === s ? " voll" : "")} aria-pressed={ich.sprache === s} onClick={() => sprache(s)}>
              {t("konto.sprache_" + s)}
            </button>
          ))}
        </div>
      </section>
      <section className="panel">
        <h2>{t("konto.passwort_aendern")}</h2>
        <form onSubmit={passwort}>
          <label className="feld">
            <span>{t("konto.passwort_alt")}</span>
            <input type="password" autoComplete="current-password" value={alt} onChange={(e) => setAlt(e.target.value)} required />
          </label>
          <label className="feld">
            <span>{t("konto.passwort_neu")}</span>
            <input type="password" autoComplete="new-password" minLength={12} value={neu} onChange={(e) => setNeu(e.target.value)} required />
            <small>{t("konto.passwort_hilfe")}</small>
          </label>
          <div className="reihe">
            <button className="knopf voll">{t("konto.speichern")}</button>
          </div>
        </form>
      </section>
      <section className="panel">
        <h2>{t("zweifaktor.titel")}</h2>
        {ich.zwei_faktor_aktiv ? (
          <>
            <p>{t("zweifaktor.aktiv")}</p>
            <form onSubmit={neueCodes} className="reihe">
              <label className="feld">
                <span>{t("anmeldung.code")}</span>
                <input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
              </label>
              <button className="knopf">{t("zweifaktor.codes_neu")}</button>
            </form>
            {codes && <CodeListe codes={codes} />}
          </>
        ) : einrichten ? (
          <ZweiFaktorEinrichten
            pflicht={false}
            onFertig={() => {
              setEinrichten(false);
              onGeaendert();
            }}
          />
        ) : (
          <button className="knopf" onClick={() => setEinrichten(true)}>
            {t("zweifaktor.einrichten")}
          </button>
        )}
      </section>
      {meldung && (
        <p className="meldung" role="status">
          {meldung}
        </p>
      )}
      {fehler && (
        <p className="meldung fehler" role="alert">
          {fehler}
        </p>
      )}
      <p className="leise">{t("konto.version", ich.version)}</p>
    </div>
  );
}
