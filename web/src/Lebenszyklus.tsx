// SPDX-License-Identifier: AGPL-3.0-only

// Lebenszyklus eines Kontos: Wechsel in eine andere Einheit (sofort oder zum
// Stichtag, mit Gruppenabgleich nach Vorlage) und geplante Vorgänge, die der
// Server am Tag ausführt.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { datum, useT, useTexte } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { ouPfad, rdn, type Freigabe, type OU } from "./Verzeichnis";
import { Zst } from "./Zustand";

export interface Vorgang {
  id: string;
  konto_id: string;
  konto: string;
  art: "austritt" | "wechsel" | "gruppe_weg";
  faellig_am: string;
  daten: Record<string, unknown>;
  status: "geplant" | "laeuft" | "erledigt" | "fehler" | "abgebrochen";
  von: string;
  erstellt_am: string;
  ergebnis?: Record<string, unknown>;
}

export function WechselFormular(p: { mandant: string; kontoId: string; ouJetzt: string; onFertig: () => void; onAbbrechen: () => void }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [ziele, setZiele] = useState<OU[]>([]);
  const [f, setF] = useState({ ou_id: "", datum: "", gruppen_abgleichen: true, grund: "" });
  useEffect(() => {
    void ausfuehren(async () => {
      const [o, st] = await Promise.all([
        api<{ ous: OU[] }>("GET", `/api/v1/ad/${p.mandant}/ous`),
        api<{ freigaben: Freigabe[] }>("GET", `/api/v1/ad/${p.mandant}`),
      ]);
      const basen = st.freigaben.filter((x) => x.modus === "schreiben" && x.gefunden).map((x) => x.dn.toLowerCase());
      setZiele(
        o.ous.filter(
          (x) =>
            x.dn.toLowerCase() !== p.ouJetzt.toLowerCase() && basen.some((b) => x.dn.toLowerCase() === b || x.dn.toLowerCase().endsWith("," + b)),
        ),
      );
    });
  }, [ausfuehren, p.mandant, p.ouJetzt]);
  return (
    <form
      className="unterpanel"
      onSubmit={(e) => {
        e.preventDefault();
        void ausfuehren(async () => {
          const r = await api<{ bestaetigung?: string }>("POST", `/api/v1/ad/${p.mandant}/konten/${p.kontoId}/wechsel`, f);
          if (r?.bestaetigung) return t("sicher.wartet");
          p.onFertig();
        }, f.datum ? t("leben.ok_geplant", f.datum) : t("leben.ok_wechsel"));
      }}
    >
      <p className="leise">{t("leben.wechsel_text")}</p>
      <label className="feld">
        <span>{t("leben.ziel")}</span>
        <select value={f.ou_id} required onChange={(e) => setF({ ...f, ou_id: e.target.value })}>
          <option value="">{t("ad.ou_waehlen_kurz")}</option>
          {ziele.map((o) => (
            <option key={o.id} value={o.id}>
              {ouPfad(o.dn)}
            </option>
          ))}
        </select>
      </label>
      <label className="feld">
        <span>{t("leben.ab")}</span>
        <input type="date" value={f.datum} onChange={(e) => setF({ ...f, datum: e.target.value })} />
        <small className="leise">{t("leben.ab_hinweis")}</small>
      </label>
      <label className="haken-feld">
        <input type="checkbox" checked={f.gruppen_abgleichen} onChange={(e) => setF({ ...f, gruppen_abgleichen: e.target.checked })} />
        <span>{t("leben.abgleichen")}</span>
      </label>
      <label className="feld">
        <span>{t("ad.grund")}</span>
        <input value={f.grund} maxLength={300} onChange={(e) => setF({ ...f, grund: e.target.value })} />
      </label>
      <div className="reihe">
        <button className="knopf voll">{f.datum ? t("leben.planen") : t("leben.wechseln")}</button>
        <button type="button" className="knopf" onClick={p.onAbbrechen}>
          {t("verw.abbrechen")}
        </button>
      </div>
      {anzeige}
    </form>
  );
}

export function vorgangForm(s: Vorgang["status"]): "ok" | "warn" | "krit" | "aus" {
  return s === "erledigt" ? "ok" : s === "fehler" ? "krit" : s === "abgebrochen" ? "aus" : "warn";
}

/** Geplante und kürzlich erledigte Vorgänge, für ein Konto oder alle. */
export function Vorgaenge(p: { mandant: string; kontoId?: string; darf: boolean; stand?: number; panel?: boolean }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Vorgang[]>([]);
  const laden = useCallback(async () => {
    const q = p.kontoId ? "?konto=" + p.kontoId : "";
    setListe((await api<{ vorgaenge: Vorgang[] }>("GET", `/api/v1/ad/${p.mandant}/vorgaenge${q}`)).vorgaenge);
  }, [p.mandant, p.kontoId]);
  useEffect(() => {
    void ausfuehren(laden);
  }, [ausfuehren, laden, p.stand]);
  if (liste.length === 0) return p.panel ? null : <>{anzeige}</>;
  const Rahmen = p.panel ? "section" : "div";
  return (
    <Rahmen className={p.panel ? "panel vorgaenge" : "vorgaenge"}>
      {p.panel ? <h2>{t("leben.steht_an")}</h2> : <h3>{t("leben.vorgaenge")}</h3>}
      <ul className="liste-schlicht">
        {liste.map((v) => (
          <li key={v.id} className="reihe zwischen">
            <span>
              <strong>{t("leben.art_" + v.art)}</strong>
              {!p.kontoId && " · " + v.konto}
              {v.art === "gruppe_weg" && typeof v.daten.gruppe_dn === "string"
                ? " · " + rdn(v.daten.gruppe_dn) + " · " + t("leben.befristet_bis", String(v.daten.bis ?? ""))
                : " · " + t("leben.am", v.faellig_am)}
              {v.art === "wechsel" && typeof v.daten.ziel_dn === "string" && " → " + ouPfad(v.daten.ziel_dn)}
              <small className="block leise">
                {t("leben.geplant_von", v.von || "–", datum(v.erstellt_am, sprache))}
                {typeof v.ergebnis?.fehler === "string" && " · " + v.ergebnis.fehler}
              </small>
            </span>
            <span className="reihe">
              <Zst form={vorgangForm(v.status)} text={t("leben.status_" + v.status)} />
              {p.darf && v.status === "geplant" && (
                <button
                  type="button"
                  className="klein"
                  onClick={() =>
                    fragen(t("leben.frage_abbrechen", t("leben.art_" + v.art), v.konto), t("leben.abbrechen"), () =>
                      ausfuehren(async () => {
                        await api("DELETE", `/api/v1/ad/${p.mandant}/vorgaenge/${v.id}`);
                        await laden();
                      }),
                    )
                  }
                >
                  {t("leben.abbrechen")}
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>
      {anzeige}
      {element}
    </Rahmen>
  );
}

interface Regel {
  muster: string;
  stellen: number;
  naechste_nummer: number;
  eigene: boolean;
  darf_aendern: boolean;
}

/** Namensregel für Anmeldenamen mit Nummernkreis (Admins). */
export function Namensregel({ mandant }: { mandant: string }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [r, setR] = useState<Regel | null>(null);
  const [probe, setProbe] = useState("");
  useEffect(() => {
    void ausfuehren(async () => setR(await api<Regel>("GET", `/api/v1/ad/${mandant}/namensregel`)));
  }, [ausfuehren, mandant]);
  if (!r) return null;
  return (
    <section className="panel">
      <h2>{t("leben.regel_titel")}</h2>
      <p className="leise">{t("leben.regel_text", "{nr}")}</p>
      <form
        className="formular"
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            await api("PUT", `/api/v1/ad/${mandant}/namensregel`, { muster: r.muster, stellen: r.stellen, naechste_nummer: r.naechste_nummer });
            const x = await api<{ anmeldename: string }>("POST", `/api/v1/ad/${mandant}/anmeldename`, { vorname: "Erika", nachname: "Mustermann" });
            setProbe(x.anmeldename);
          }, t("konto.gespeichert"));
        }}
      >
        <div className="raster-2">
          <label className="feld">
            <span>{t("leben.muster")}</span>
            <input className="mono" value={r.muster} maxLength={60} disabled={!r.darf_aendern} onChange={(e) => setR({ ...r, muster: e.target.value })} />
            <small className="leise">{t("leben.muster_hinweis", "{vorname}", "{nachname}", "{v}", "{n}", "{nr}")}</small>
          </label>
          <label className="feld">
            <span>{t("leben.stellen")}</span>
            <input type="number" min={1} max={8} value={r.stellen} disabled={!r.darf_aendern} onChange={(e) => setR({ ...r, stellen: Number(e.target.value) })} />
          </label>
          <label className="feld">
            <span>{t("leben.naechste")}</span>
            <input
              type="number"
              min={0}
              value={r.naechste_nummer}
              disabled={!r.darf_aendern}
              onChange={(e) => setR({ ...r, naechste_nummer: Number(e.target.value) })}
            />
          </label>
        </div>
        {probe && <p className="hinweis-text">{t("leben.probe", probe)}</p>}
        {r.darf_aendern && (
          <div className="reihe">
            <button className="knopf voll">{t("verw.speichern")}</button>
          </div>
        )}
      </form>
      {anzeige}
    </section>
  );
}
