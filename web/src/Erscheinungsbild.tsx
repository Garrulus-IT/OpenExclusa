// SPDX-License-Identifier: AGPL-3.0-only

// Einstellungsseite Erscheinungsbild: Vorgabe der Installation (Betreiber,
// mit sperrbaren Feldern) und je Mandant (Admins). Der Server rechnet die
// Farbwerte und misst die Kontraste; die Vorschau zeigt genau diese Werte.
// Im Feinschliff lässt sich jeder Wert einzeln setzen (alle Farben je
// Darstellung, Schriftgrößen, Abstände, Rundungen), dazu eigene Schrift,
// Favicon, Bild der Anmeldeseite und Fußzeile. Kein freies CSS. Änderungen
// an der Vorgabe der Installation gelten für alle und brauchen einen frischen
// Code aus der Authenticator-App.
//
// Diese Datei stammt aus dem Modul github.com/garrulus-it/erscheinungsbild
// (web/) und wird unverändert in web/src kopiert; ein Test im Programm prüft
// den Gleichstand. Was vom Programm kommt, steht in erscheinungsbildUmgebung.ts
// (siehe web/LIESMICH.md im Modul).

import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { adresse, api, ApiError, datum, MAILS, PRODUKT, useMeldung, useT, useTexte, VORSCHAU, Zst } from "./erscheinungsbildUmgebung";
import { markeGeaendert } from "./markeLaufzeit";

interface Daten {
  schema?: number;
  name?: string;
  markenfarbe?: string;
  leiste?: "" | "nacht" | "marke";
  schrift?: "" | "d-din" | "system" | "eigene";
  siegel?: boolean | null;
  hinweis_anmeldung?: string;
  mail?: { name?: string; knopffarbe?: string };
  werte?: Werte;
  fusszeile?: string;
  gesperrt?: string[];
}

interface Werte {
  hell?: Record<string, string>;
  dunkel?: Record<string, string>;
  alle?: Record<string, string>;
}

interface WertDef {
  name: string;
  art: "farbe" | "laenge";
  gruppe: string;
  einheit?: string;
  min?: number;
  max?: number;
}

// Weitere Dateien neben den Logos.
const DATEIEN = ["schriftdatei", "schriftdatei_fett", "favicon", "anmeldebild"] as const;
type DateiName = (typeof DATEIEN)[number];

interface Pruefung {
  thema: string;
  paar: string;
  wert: number;
  ziel: number;
  erfuellt: boolean;
}

interface Tokens {
  hell: Record<string, string>;
  dunkel: Record<string, string>;
  pruefungen: Pruefung[];
  konflikte: { thema: string; zustand: string; abstand: number }[] | null;
  angepasst: Record<string, boolean>;
}

interface Wirksam {
  name: string;
  markenfarbe: string;
  leiste: string;
  schrift: string;
  siegel: boolean;
  hinweis_anmeldung: string;
  mail_name: string;
  mail_knopffarbe: string;
  werte?: Werte;
  fusszeile: string;
  herkunft: Record<string, string>;
}

interface Ansicht {
  eigene: Daten;
  logo: { hell: boolean; dunkel: boolean; hell_sha256?: string };
  version: number;
  wirksam: Wirksam;
  geerbt: Wirksam;
  tokens: Tokens;
  gesperrt: string[] | null;
  versionen: { version: number; aktion: string; von_version: number | null; von: string; am: string }[];
  felder: string[];
  dateien: Partial<Record<DateiName, string>>;
  werte_liste: WertDef[];
  familie: { hell: Record<string, string>; dunkel: Record<string, string>; alle: Record<string, string> };
}

type LogoWahl = { art: "behalten" } | { art: "entfernen" } | { art: "neu"; typ: string; daten: string; name: string };

function liesDatei(f: File): Promise<string> {
  return new Promise((ok, fehler) => {
    const r = new FileReader();
    r.onload = () => {
      const s = String(r.result);
      ok(s.slice(s.indexOf(",") + 1));
    };
    r.onerror = () => fehler(r.error);
    r.readAsDataURL(f);
  });
}

export function Erscheinungsbild({ ebene }: { ebene: string }) {
  const t = useT();
  const { sprache } = useTexte();
  const { ausfuehren, anzeige } = useMeldung(t);
  const installation = ebene === "installation";
  const [a, setA] = useState<Ansicht | null>(null);
  const [d, setD] = useState<Daten>({});
  const [logo, setLogo] = useState<LogoWahl>({ art: "behalten" });
  const [logoDunkel, setLogoDunkel] = useState<LogoWahl>({ art: "behalten" });
  const [dateien, setDateien] = useState<Record<DateiName, LogoWahl>>({
    schriftdatei: { art: "behalten" },
    schriftdatei_fett: { art: "behalten" },
    favicon: { art: "behalten" },
    anmeldebild: { art: "behalten" },
  });
  const [tok, setTok] = useState<Tokens | null>(null);
  const [vorschauFehler, setVorschauFehler] = useState("");
  const [frageZurueck, setFrageZurueck] = useState(false);
  const [code, setCode] = useState("");
  const importFeld = useRef<HTMLInputElement>(null);
  const pfad = `/api/v1/erscheinungsbild/${ebene}`;

  const uebernehmen = (x: Ansicht) => {
    setA(x);
    setCode("");
    setD({ ...x.eigene, mail: { ...(x.eigene.mail ?? {}) } });
    setLogo({ art: "behalten" });
    setLogoDunkel({ art: "behalten" });
    setDateien({ schriftdatei: { art: "behalten" }, schriftdatei_fett: { art: "behalten" }, favicon: { art: "behalten" }, anmeldebild: { art: "behalten" } });
    setTok(x.tokens);
  };
  useEffect(() => {
    void ausfuehren(async () => uebernehmen(await api<Ansicht>("GET", pfad)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ausfuehren, pfad]);

  const nutzlast = useMemo(() => {
    const body: Record<string, unknown> = { ...d, schema: 1 };
    if (!installation) delete body.gesperrt;
    const bild = (w: LogoWahl, feld: string, behalten: string, vorhanden: boolean) => {
      if (w.art === "neu") body[feld] = { typ: w.typ, daten: w.daten };
      else if (w.art === "behalten" && vorhanden) body[behalten] = true;
    };
    bild(logo, "logo", "logo_behalten", !!a?.logo.hell);
    bild(logoDunkel, "logo_dunkel", "logo_dunkel_behalten", !!a?.logo.dunkel);
    const behalten: string[] = [];
    for (const n of DATEIEN) {
      const w = dateien[n];
      if (w.art === "neu") body[n] = { typ: w.typ, daten: w.daten };
      else if (w.art === "behalten" && a?.dateien?.[n]) behalten.push(n);
    }
    body.behalten = behalten;
    return body;
  }, [d, logo, logoDunkel, dateien, a, installation]);

  // Vorschau: dieselbe Rechnung wie beim Speichern, kurz verzögert.
  useEffect(() => {
    if (!a) return;
    const h = window.setTimeout(() => {
      api<{ tokens: Tokens }>("POST", pfad + "/vorschau", nutzlast)
        .then((r) => {
          setTok(r.tokens);
          setVorschauFehler("");
        })
        .catch((e) => setVorschauFehler(e instanceof ApiError ? e.message : ""));
    }, 300);
    return () => window.clearTimeout(h);
  }, [nutzlast, a, pfad]);

  // Installation: Code mitschicken (Speichern, Einspielen, Zurückholen, Zurücksetzen).
  const mitCode = (body: Record<string, unknown> = {}) => (installation ? { ...body, code: code.trim() } : body);

  if (!a) return <>{anzeige}</>;
  const gesperrt = new Set(a.gesperrt ?? []);
  const zu = (f: string) => !installation && gesperrt.has(f);
  const geerbt = (f: keyof Wirksam) => String(a.geerbt[f] ?? "");
  const set = (p: Partial<Daten>) => setD((x) => ({ ...x, ...p }));
  const sperreSchalter = (f: string) =>
    installation && (
      <label className="haken-feld klein">
        <input
          type="checkbox"
          checked={(d.gesperrt ?? []).includes(f)}
          onChange={(e) =>
            set({ gesperrt: e.target.checked ? [...(d.gesperrt ?? []), f] : (d.gesperrt ?? []).filter((x) => x !== f) })
          }
        />
        <span>{t("marke.sperren")}</span>
      </label>
    );
  const sperrHinweis = (f: string) => zu(f) && <small className="leise">{t("marke.gesperrt_hinweis")}</small>;
  const konflikte = tok?.konflikte ?? [];
  const ok = tok ? tok.pruefungen.every((p) => p.erfuellt) : true;

  const logoFeld = (label: string, w: LogoWahl, setW: (x: LogoWahl) => void, vorhanden: boolean, dunkel: boolean) => (
    <div className="feld">
      <span>{label}</span>
      <div className="reihe">
        {vorhanden && w.art === "behalten" && (
          <span className="logo-platte gross">
            <img src={adresse(`/api/v1/marke/logo?${dunkel ? "dunkel=1&" : ""}v=${a.version}${installation ? "" : "&mandant=" + ebene}`)} alt="" />
          </span>
        )}
        {w.art === "neu" && <span className="mono klein-text">{w.name}</span>}
        <label className="knopf">
          {t("marke.logo_waehlen")}
          <input
            type="file"
            className="unsichtbar"
            accept="image/png,image/svg+xml"
            disabled={zu("logo")}
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (!f) return;
              setW({ art: "neu", typ: f.type === "image/svg+xml" ? "image/svg+xml" : "image/png", daten: await liesDatei(f), name: f.name });
              e.target.value = "";
            }}
          />
        </label>
        {(vorhanden || w.art === "neu") && w.art !== "entfernen" && (
          <button type="button" className="knopf leise" disabled={zu("logo")} onClick={() => setW({ art: "entfernen" })}>
            {t("marke.logo_entfernen")}
          </button>
        )}
        {w.art === "entfernen" && <span className="klein-text">{t("marke.logo_wird_entfernt")}</span>}
      </div>
    </div>
  );

  const dateiFeld = (n: DateiName, label: string, accept: string) => {
    const w = dateien[n];
    const vorhanden = !!a.dateien?.[n];
    const setW = (x: LogoWahl) => setDateien((alt) => ({ ...alt, [n]: x }));
    const sperre = n === "schriftdatei_fett" ? "schriftdatei" : n;
    return (
      <div className="feld">
        <span>{label}</span>
        <div className="reihe">
          {vorhanden && w.art === "behalten" && n !== "schriftdatei" && n !== "schriftdatei_fett" && (
            <span className="logo-platte">
              <img src={adresse(`/api/v1/marke/datei/${n}?v=${a.version}${installation ? "" : "&mandant=" + ebene}`)} alt="" />
            </span>
          )}
          {vorhanden && w.art === "behalten" && (n === "schriftdatei" || n === "schriftdatei_fett") && (
            <span className="mono klein-text">{t("marke.datei_vorhanden")}</span>
          )}
          {w.art === "neu" && <span className="mono klein-text">{w.name}</span>}
          <label className="knopf">
            {t("marke.datei_waehlen")}
            <input
              type="file"
              className="unsichtbar"
              accept={accept}
              disabled={zu(sperre)}
              onChange={async (e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                const typ = n.startsWith("schrift") ? "font/woff2" : f.type === "image/svg+xml" ? "image/svg+xml" : "image/png";
                setW({ art: "neu", typ, daten: await liesDatei(f), name: f.name });
                e.target.value = "";
              }}
            />
          </label>
          {(vorhanden || w.art === "neu") && w.art !== "entfernen" && (
            <button type="button" className="knopf leise" disabled={zu(sperre)} onClick={() => setW({ art: "entfernen" })}>
              {t("marke.logo_entfernen")}
            </button>
          )}
          {w.art === "entfernen" && <span className="klein-text">{t("marke.logo_wird_entfernt")}</span>}
        </div>
        {sperrHinweis(sperre)}
      </div>
    );
  };

  return (
    <div className="marke-seite">
      <section className="panel">
        <h2>{installation ? t("marke.titel_installation") : t("marke.titel_mandant")}</h2>
        <p className="klein-text">{installation ? t("marke.erklaerung_installation") : t("marke.erklaerung_mandant")}</p>
        <form
          className="formular"
          onSubmit={(e) => {
            e.preventDefault();
            void ausfuehren(async () => {
              uebernehmen(await api<Ansicht>("PUT", pfad, mitCode(nutzlast)));
              markeGeaendert();
            }, t("konto.gespeichert"));
          }}
        >
          <div className="raster-2">
            <label className="feld">
              <span>{t("marke.name")}</span>
              <input value={d.name ?? ""} maxLength={60} disabled={zu("name")} placeholder={geerbt("name") || PRODUKT} onChange={(e) => set({ name: e.target.value })} />
              {sperrHinweis("name")}
              {sperreSchalter("name")}
            </label>
            <div className="feld">
              <span>{t("marke.markenfarbe")}</span>
              <div className="reihe">
                <input
                  type="color"
                  aria-label={t("marke.markenfarbe")}
                  value={d.markenfarbe || geerbt("markenfarbe") || "#0b6a8a"}
                  disabled={zu("markenfarbe")}
                  onChange={(e) => set({ markenfarbe: e.target.value })}
                />
                <input
                  className="mono kurz"
                  value={d.markenfarbe ?? ""}
                  maxLength={7}
                  placeholder={geerbt("markenfarbe") || "#0b6a8a"}
                  disabled={zu("markenfarbe")}
                  onChange={(e) => set({ markenfarbe: e.target.value.trim() })}
                  aria-label={t("marke.markenfarbe_hex")}
                />
                {d.markenfarbe && (
                  <button type="button" className="knopf leise" onClick={() => set({ markenfarbe: "" })}>
                    {t("marke.erben")}
                  </button>
                )}
              </div>
              {sperrHinweis("markenfarbe")}
              {sperreSchalter("markenfarbe")}
            </div>
          </div>
          {logoFeld(t("marke.logo"), logo, setLogo, a.logo.hell, false)}
          {logoFeld(t("marke.logo_dunkel"), logoDunkel, setLogoDunkel, a.logo.dunkel, true)}
          <p className="klein-text">{t("marke.logo_hinweis")}</p>
          {sperreSchalter("logo")}
          <fieldset className="feld">
            <legend>{t("marke.leiste")}</legend>
            {(["", "nacht", "marke"] as const).map((v) => (
              <label key={v || "erben"} className="haken-feld">
                <input type="radio" name="leiste" checked={(d.leiste ?? "") === v} disabled={zu("leiste")} onChange={() => set({ leiste: v })} />
                <span>{v === "" ? t("marke.erben_wert", t("marke.leiste_" + (geerbt("leiste") || "nacht"))) : t("marke.leiste_" + v)}</span>
              </label>
            ))}
            {sperrHinweis("leiste")}
            {sperreSchalter("leiste")}
          </fieldset>
          <fieldset className="feld">
            <legend>{t("marke.schrift")}</legend>
            {(["", "d-din", "system", "eigene"] as const).map((v) => (
              <label key={v || "erben"} className="haken-feld">
                <input type="radio" name="schrift" checked={(d.schrift ?? "") === v} disabled={zu("schrift")} onChange={() => set({ schrift: v })} />
                <span>{v === "" ? t("marke.erben_wert", t("marke.schrift_" + (geerbt("schrift") || "d-din"))) : t("marke.schrift_" + v)}</span>
              </label>
            ))}
            {sperrHinweis("schrift")}
            {sperreSchalter("schrift")}
            {(d.schrift === "eigene" || dateien.schriftdatei.art === "neu" || !!a.dateien?.schriftdatei) && (
              <div className="unterpanel">
                <p className="klein-text">{t("marke.schrift_eigene_hinweis")}</p>
                {dateiFeld("schriftdatei", t("marke.schriftdatei"), ".woff2,font/woff2")}
                {dateiFeld("schriftdatei_fett", t("marke.schriftdatei_fett"), ".woff2,font/woff2")}
                {sperreSchalter("schriftdatei")}
              </div>
            )}
          </fieldset>
          <fieldset className="feld">
            <legend>{t("marke.siegel")}</legend>
            {([null, true, false] as const).map((v) => (
              <label key={String(v)} className="haken-feld">
                <input type="radio" name="siegel" checked={(d.siegel ?? null) === v} disabled={zu("siegel")} onChange={() => set({ siegel: v })} />
                <span>{v === null ? t("marke.erben_wert", a.geerbt.siegel ? t("marke.an") : t("marke.aus")) : v ? t("marke.an") : t("marke.aus")}</span>
              </label>
            ))}
            {sperrHinweis("siegel")}
            {sperreSchalter("siegel")}
          </fieldset>
          {installation && (
            <label className="feld">
              <span>{t("marke.hinweis_anmeldung")}</span>
              <textarea rows={3} maxLength={500} value={d.hinweis_anmeldung ?? ""} onChange={(e) => set({ hinweis_anmeldung: e.target.value })} />
              {sperreSchalter("hinweis_anmeldung")}
            </label>
          )}
          {MAILS && (
            <div className="raster-2">
              <label className="feld">
                <span>{t("marke.mail_name")}</span>
                <input
                  value={d.mail?.name ?? ""}
                  maxLength={60}
                  disabled={zu("mail_name")}
                  placeholder={geerbt("mail_name") || d.name || geerbt("name") || PRODUKT}
                  onChange={(e) => set({ mail: { ...d.mail, name: e.target.value } })}
                />
                {sperrHinweis("mail_name")}
                {sperreSchalter("mail_name")}
              </label>
              <label className="feld">
                <span>{t("marke.mail_knopf")}</span>
                <input
                  className="mono"
                  maxLength={7}
                  value={d.mail?.knopffarbe ?? ""}
                  placeholder={geerbt("mail_knopffarbe") || t("marke.wie_marke")}
                  disabled={zu("mail_knopffarbe")}
                  onChange={(e) => set({ mail: { ...d.mail, knopffarbe: e.target.value.trim() } })}
                />
                {sperrHinweis("mail_knopffarbe")}
                {sperreSchalter("mail_knopffarbe")}
              </label>
            </div>
          )}
          <label className="feld">
            <span>{t("marke.fusszeile")}</span>
            <input
              value={d.fusszeile ?? ""}
              maxLength={120}
              disabled={zu("fusszeile")}
              placeholder={geerbt("fusszeile") || PRODUKT + " · Garrulus IT"}
              onChange={(e) => set({ fusszeile: e.target.value })}
            />
            <small className="leise">{t("marke.fusszeile_hinweis")}</small>
            {sperrHinweis("fusszeile")}
            {sperreSchalter("fusszeile")}
          </label>
          {dateiFeld("favicon", t("marke.favicon"), "image/png,image/svg+xml")}
          {sperreSchalter("favicon")}
          {dateiFeld("anmeldebild", t("marke.anmeldebild"), "image/png,image/svg+xml")}
          {sperreSchalter("anmeldebild")}
          <Feinschliff
            liste={a.werte_liste}
            familie={a.familie}
            geerbt={a.geerbt.werte ?? {}}
            werte={d.werte ?? {}}
            gesperrt={zu("werte")}
            onWerte={(w) => set({ werte: w })}
          />
          {sperreSchalter("werte")}
          {vorschauFehler && (
            <p className="meldung fehler" role="alert">
              {vorschauFehler}
            </p>
          )}
          {installation && (
            <label className="feld">
              <span>{t("marke.code")}</span>
              <input
                className="mono kurz"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                aria-describedby="marke-code-hinweis"
              />
              <small id="marke-code-hinweis" className="leise">
                {t("marke.code_hinweis")}
              </small>
            </label>
          )}
          <div className="reihe">
            <button className="knopf voll" disabled={!ok || !!vorschauFehler}>
              {t("verw.speichern")}
            </button>
            <a className="knopf" href={adresse(pfad + "/export")} download="erscheinungsbild.json">
              {t("marke.export")}
            </a>
            <button type="button" className="knopf" onClick={() => importFeld.current?.click()}>
              {t("marke.import")}
            </button>
            <input
              ref={importFeld}
              type="file"
              accept="application/json,.json"
              className="unsichtbar"
              tabIndex={-1}
              aria-label={t("marke.import")}
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                const text = await f.text();
                void ausfuehren(async () => {
                  let roh: unknown;
                  try {
                    roh = JSON.parse(text);
                  } catch {
                    throw new ApiError(400, t("marke.import_kaputt"));
                  }
                  uebernehmen(await api<Ansicht>("POST", pfad + "/import", installation ? mitCode({ datei: roh }) : roh));
                  markeGeaendert();
                }, t("marke.import_ok"));
              }}
            />
            <button type="button" className="knopf leise" onClick={() => setFrageZurueck(true)}>
              {installation ? t("marke.zur_familie") : t("marke.zur_vorgabe")}
            </button>
          </div>
          {frageZurueck && (
            <div className="meldung warnung" role="alertdialog" aria-label={t("marke.zur_vorgabe")}>
              <p>{t("marke.frage_zurueck")}</p>
              <div className="reihe">
                <button
                  type="button"
                  className="knopf voll"
                  onClick={() => {
                    setFrageZurueck(false);
                    void ausfuehren(async () => {
                      uebernehmen(await api<Ansicht>("DELETE", pfad, installation ? mitCode() : undefined));
                      markeGeaendert();
                    }, t("konto.gespeichert"));
                  }}
                >
                  {t("marke.ja_zurueck")}
                </button>
                <button type="button" className="knopf" onClick={() => setFrageZurueck(false)}>
                  {t("verw.abbrechen")}
                </button>
              </div>
            </div>
          )}
        </form>
        {anzeige}
      </section>

      {tok && <Vorschau tok={tok} name={d.name || geerbt("name") || PRODUKT} />}

      {tok && (
        <section className="panel">
          <h2>{t("marke.kontrast")}</h2>
          {konflikte.length > 0 && (
            <p className="meldung warnung">
              {t(
                "marke.konflikt",
                [...new Set(konflikte.map((k) => t("marke.zustand_" + k.zustand)))].join(", "),
              )}
            </p>
          )}
          {(tok.angepasst.hell || tok.angepasst.dunkel) && <p className="hinweis-text">{t("marke.angepasst")}</p>}
          <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("marke.kontrast")}>
            <table className="daten">
              <thead>
                <tr>
                  <th>{t("marke.spalte_thema")}</th>
                  <th>{t("marke.spalte_paar")}</th>
                  <th>{t("marke.spalte_wert")}</th>
                  <th>{t("marke.spalte_ziel")}</th>
                </tr>
              </thead>
              <tbody>
                {tok.pruefungen.map((p) => (
                  <tr key={p.thema + p.paar}>
                    <td>{t("marke.thema_" + p.thema)}</td>
                    <td className="mono">{p.paar}</td>
                    <td>
                      <Zst form={p.erfuellt ? "ok" : "krit"} text={p.wert.toFixed(2) + " : 1"} />
                    </td>
                    <td>{p.ziel.toFixed(1)} : 1</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="panel">
        <h2>{t("marke.versionen")}</h2>
        {a.versionen.length === 0 ? (
          <p className="leer">{t("marke.keine_versionen")}</p>
        ) : (
          <ul className="liste-schlicht">
            {a.versionen.map((v) => (
              <li key={v.version} className="reihe zwischen">
                <span>
                  <strong>{t("marke.version_n", v.version)}</strong> · {t("marke.aktion_" + v.aktion)}
                  {v.von_version ? " " + t("marke.aus_version", v.von_version) : ""} · {v.von || "–"} · {datum(v.am, sprache)}
                </span>
                {v.version !== a.version && (
                  <button
                    type="button"
                    className="knopf klein"
                    onClick={() =>
                      void ausfuehren(async () => {
                        uebernehmen(await api<Ansicht>("POST", `${pfad}/zurueckholen/${v.version}`, installation ? mitCode() : undefined));
                        markeGeaendert();
                      }, t("marke.zurueckgeholt", v.version))
                    }
                  >
                    {t("marke.zurueckholen")}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

/** Kleine Vorschau mit den vom Server gerechneten Werten, hell und dunkel. */
function Vorschau({ tok, name }: { tok: Tokens; name: string }) {
  const t = useT();
  const stil = (m: Record<string, string>): CSSProperties =>
    ({
      ...Object.fromEntries(Object.entries(m).filter(([k]) => k !== "marke-linie").map(([k, v]) => ["--" + k, v])),
      "--v-marke": m["marke"],
      "--v-tief": m["marke-tief"],
      "--v-hauch": m["marke-hauch"],
      "--v-auf": m["auf-marke"],
      "--v-nacht": m["nacht"],
      "--v-linie": m["marke-linie"] ?? m["marke"],
    }) as CSSProperties;
  return (
    <section className="panel">
      <h2>{t("marke.vorschau")}</h2>
      <div className="marke-vorschau-paar">
        {(["hell", "dunkel"] as const).map((th) => (
          <div key={th} className="marke-vorschau" data-vorschau={th} style={stil(tok[th])}>
            <div className="v-leiste">
              <strong>{name}</strong>
              {VORSCHAU.nav.map((k, i) => (
                <span key={k} className={"v-nav" + (i === 0 ? " aktiv" : "")}>
                  {t(k)}
                </span>
              ))}
            </div>
            <div className="v-arbeit">
              <div className="v-kopf">{t("marke.thema_" + th)}</div>
              <div className="v-inhalt">
                <span className="v-knopf">{t("verw.speichern")}</span>
                <span className="v-link">{t("marke.vorschau_link")}</span>
                <span className="v-markiert">{t("marke.vorschau_markiert")}</span>
                <span className="zst-liste">
                  {VORSCHAU.zustaende.map(([form, k]) => (
                    <Zst key={k} form={form} text={t(k)} />
                  ))}
                </span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

/** Feinschliff: jeden Wert einzeln setzen. Leer heißt erben (vom
 *  übergeordneten Mandanten, der Installation oder der Familie). */
function Feinschliff({
  liste,
  familie,
  geerbt,
  werte,
  gesperrt,
  onWerte,
}: {
  liste: WertDef[];
  familie: { hell: Record<string, string>; dunkel: Record<string, string>; alle: Record<string, string> };
  geerbt: Werte;
  werte: Werte;
  gesperrt: boolean;
  onWerte: (w: Werte) => void;
}) {
  const t = useT();
  const gruppen = [...new Set(liste.map((x) => x.gruppe))];
  const name = (n: string) => {
    const k = "marke.wert_" + n;
    const s = t(k);
    return s === k ? n : s;
  };
  const setzen = (teil: "hell" | "dunkel" | "alle", n: string, v: string) => {
    const neu: Werte = { hell: { ...(werte.hell ?? {}) }, dunkel: { ...(werte.dunkel ?? {}) }, alle: { ...(werte.alle ?? {}) } };
    const m = neu[teil]!;
    if (v === "") delete m[n];
    else m[n] = v;
    onWerte(neu);
  };
  const farbe = (teil: "hell" | "dunkel", n: string) => {
    const eigen = werte[teil]?.[n] ?? "";
    const vorgabe = geerbt[teil]?.[n] ?? familie[teil][n];
    const id = `fein-${teil}-${n}`;
    return (
      <div className="reihe fein-farbe">
        <input
          type="color"
          aria-label={name(n) + " (" + t("marke.thema_" + teil) + ")"}
          value={eigen || vorgabe}
          disabled={gesperrt}
          onChange={(e) => setzen(teil, n, e.target.value)}
        />
        <input
          id={id}
          className="mono kurz"
          maxLength={7}
          value={eigen}
          placeholder={vorgabe}
          disabled={gesperrt}
          aria-label={name(n) + " (" + t("marke.thema_" + teil) + ", " + t("marke.markenfarbe_hex") + ")"}
          onChange={(e) => setzen(teil, n, e.target.value.trim())}
        />
        {eigen && (
          <button type="button" className="knopf leise klein" disabled={gesperrt} onClick={() => setzen(teil, n, "")}>
            {t("marke.erben")}
          </button>
        )}
      </div>
    );
  };
  const anzahl = Object.keys(werte.hell ?? {}).length + Object.keys(werte.dunkel ?? {}).length + Object.keys(werte.alle ?? {}).length;
  return (
    <details className="feinschliff">
      <summary>
        {t("marke.feinschliff")}
        {anzahl > 0 && <span className="leise"> · {t("marke.feinschliff_n", anzahl)}</span>}
      </summary>
      <p className="klein-text">{t("marke.feinschliff_hinweis")}</p>
      {gesperrt && <p className="leise">{t("marke.gesperrt_hinweis")}</p>}
      {gruppen.map((g) => {
        const defs = liste.filter((x) => x.gruppe === g);
        const istFarbe = defs[0]?.art === "farbe";
        return (
          <fieldset key={g} className="feld fein-gruppe">
            <legend>{t("marke.gruppe_" + g)}</legend>
            <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("marke.gruppe_" + g)}>
              <table className="daten">
                <thead>
                  <tr>
                    <th>{t("marke.spalte_wert_name")}</th>
                    {istFarbe ? (
                      <>
                        <th>{t("marke.thema_hell")}</th>
                        <th>{t("marke.thema_dunkel")}</th>
                      </>
                    ) : (
                      <th>{t("marke.spalte_groesse")}</th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {defs.map((x) => (
                    <tr key={x.name}>
                      <td>
                        {name(x.name)}
                        <small className="block leise mono">--{x.name}</small>
                      </td>
                      {istFarbe ? (
                        <>
                          <td>{farbe("hell", x.name)}</td>
                          <td>{farbe("dunkel", x.name)}</td>
                        </>
                      ) : (
                        <td>
                          <div className="reihe">
                            <input
                              className="mono kurz"
                              maxLength={10}
                              value={werte.alle?.[x.name] ?? ""}
                              placeholder={geerbt.alle?.[x.name] ?? familie.alle[x.name]}
                              disabled={gesperrt}
                              aria-label={name(x.name)}
                              onChange={(e) => setzen("alle", x.name, e.target.value.trim())}
                            />
                            <small className="leise">
                              {x.min}–{x.max} {x.einheit}
                            </small>
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </fieldset>
        );
      })}
    </details>
  );
}
