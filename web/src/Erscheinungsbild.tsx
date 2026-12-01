// SPDX-License-Identifier: AGPL-3.0-only

// Einstellungsseite Erscheinungsbild: Vorgabe der Installation (Betreiber,
// mit sperrbaren Feldern) und je Mandant (Admins). Der Server rechnet die
// Farbwerte und misst die Kontraste; die Vorschau zeigt genau diese Werte.
// Kein freies CSS, keine eigenen Schriften.

import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { api, ApiError } from "./api";
import { adresse } from "./basis";
import { datum, useT, useTexte } from "./texte";
import { useMeldung } from "./Verwaltung";
import { Zst } from "./Zustand";
import { markeGeaendert } from "./markeLaufzeit";

interface Daten {
  schema?: number;
  name?: string;
  markenfarbe?: string;
  leiste?: "" | "nacht" | "marke";
  schrift?: "" | "d-din" | "system";
  siegel?: boolean | null;
  hinweis_anmeldung?: string;
  mail?: { name?: string; knopffarbe?: string };
  gesperrt?: string[];
}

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
  const [tok, setTok] = useState<Tokens | null>(null);
  const [vorschauFehler, setVorschauFehler] = useState("");
  const [frageZurueck, setFrageZurueck] = useState(false);
  const importFeld = useRef<HTMLInputElement>(null);
  const pfad = `/api/v1/erscheinungsbild/${ebene}`;

  const uebernehmen = (x: Ansicht) => {
    setA(x);
    setD({ ...x.eigene, mail: { ...(x.eigene.mail ?? {}) } });
    setLogo({ art: "behalten" });
    setLogoDunkel({ art: "behalten" });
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
    return body;
  }, [d, logo, logoDunkel, a, installation]);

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
              uebernehmen(await api<Ansicht>("PUT", pfad, nutzlast));
              markeGeaendert();
            }, t("konto.gespeichert"));
          }}
        >
          <div className="raster-2">
            <label className="feld">
              <span>{t("marke.name")}</span>
              <input value={d.name ?? ""} maxLength={60} disabled={zu("name")} placeholder={geerbt("name") || "OpenExclusa"} onChange={(e) => set({ name: e.target.value })} />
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
            {(["", "d-din", "system"] as const).map((v) => (
              <label key={v || "erben"} className="haken-feld">
                <input type="radio" name="schrift" checked={(d.schrift ?? "") === v} disabled={zu("schrift")} onChange={() => set({ schrift: v })} />
                <span>{v === "" ? t("marke.erben_wert", t("marke.schrift_" + (geerbt("schrift") || "d-din"))) : t("marke.schrift_" + v)}</span>
              </label>
            ))}
            {sperrHinweis("schrift")}
            {sperreSchalter("schrift")}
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
          <div className="raster-2">
            <label className="feld">
              <span>{t("marke.mail_name")}</span>
              <input
                value={d.mail?.name ?? ""}
                maxLength={60}
                disabled={zu("mail_name")}
                placeholder={geerbt("mail_name") || d.name || geerbt("name") || "OpenExclusa"}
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
          {vorschauFehler && (
            <p className="meldung fehler" role="alert">
              {vorschauFehler}
            </p>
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
                  uebernehmen(await api<Ansicht>("POST", pfad + "/import", roh));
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
                      uebernehmen(await api<Ansicht>("DELETE", pfad));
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

      {tok && <Vorschau tok={tok} name={d.name || geerbt("name") || "OpenExclusa"} />}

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
                        uebernehmen(await api<Ansicht>("POST", `${pfad}/zurueckholen/${v.version}`));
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
              <span className="v-nav aktiv">{t("rahmen.uebersicht")}</span>
              <span className="v-nav">{t("rahmen.konten")}</span>
            </div>
            <div className="v-arbeit">
              <div className="v-kopf">{t("marke.thema_" + th)}</div>
              <div className="v-inhalt">
                <span className="v-knopf">{t("verw.speichern")}</span>
                <span className="v-link">{t("marke.vorschau_link")}</span>
                <span className="v-markiert">{t("marke.vorschau_markiert")}</span>
                <span className="zst-liste">
                  <Zst form="ok" text={t("ad.z_aktiv")} />
                  <Zst form="krit" text={t("ad.z_gesperrt")} />
                  <Zst form="warn" text={t("ad.z_kennwort_aendern")} />
                </span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
