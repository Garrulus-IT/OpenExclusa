// SPDX-License-Identifier: AGPL-3.0-only

// Anträge: Vorgesetzte (Rolle „antrag“) stellen Eintritt, Austritt oder
// Änderung; Verwalter und Admins bearbeiten. Ein Eintritt führt direkt in
// „Neues Konto“, vorbelegt aus dem Antrag.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { navigiere } from "./App";
import { adresse } from "./basis";
import { datum, useT, useTexte, type T } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";
import { AbgleichListe, ouPfad, type Abgleich } from "./Verzeichnis";
import { Eilig, eilig, ZustandAntrag } from "./Vorgang";
import { BesitzAnfragen } from "./Besitz";
import { Rechteantraege } from "./Rechteantrag";
import { RezertLeitung } from "./Rezert";

export interface Antrag {
  id: string;
  nummer: number;
  art: "eintritt" | "austritt" | "aenderung";
  status: "bei_leitung" | "offen" | "rueckfrage" | "angenommen" | "erledigt" | "abgelehnt" | "zurueckgezogen";
  daten: Record<string, string | boolean>;
  erstellt_am: string;
  von: string;
  von_mail: string;
  eigener: boolean;
  bearbeitet_am?: string;
  bearbeiter?: string;
  antwort?: string;
  konto_id?: string;
  mitteilung_id?: string;
  zustaendig?: string;
  zustaendig_person?: string;
  faellig_am?: string;
  eingereicht_am?: string;
  eingereicht_von?: string;
  angenommen_am?: string;
  angenommen_von?: string;
  stufe?: number;
  handeln: boolean;
  positionen?: number;
}

const FELDER: Record<Antrag["art"], { k: string; art?: "datum" | "text" | "haken" | "ou"; pflicht?: boolean }[]> = {
  eintritt: [
    { k: "vorname", pflicht: true },
    { k: "nachname", pflicht: true },
    { k: "beginn", art: "datum", pflicht: true },
    { k: "befristet_bis", art: "datum" },
    { k: "ou_id", art: "ou" },
    { k: "titel" },
    { k: "abteilung" },
    { k: "telefon" },
    { k: "wie_konto" },
    { k: "gruppen", art: "text" },
    { k: "bemerkung", art: "text" },
  ],
  austritt: [
    { k: "name", pflicht: true },
    { k: "anmeldename" },
    { k: "letzter_tag", art: "datum", pflicht: true },
    { k: "gruppen_entfernen", art: "haken" },
    { k: "bemerkung", art: "text" },
  ],
  aenderung: [
    { k: "name", pflicht: true },
    { k: "anmeldename" },
    { k: "ab", art: "datum" },
    { k: "text", art: "text", pflicht: true },
  ],
};

function tag(v: string | boolean | undefined, sprache: string): string {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return String(v ?? "");
  const [j, m, d] = v.split("-");
  return sprache === "en" ? `${d}/${m}/${j}` : `${d}.${m}.${j}`;
}

export function titelAntrag(a: Antrag, t: T): string {
  const d = a.daten;
  const name = a.art === "eintritt" ? `${d.vorname ?? ""} ${d.nachname ?? ""}`.trim() : String(d.name ?? "");
  return `${t("antrag.art_" + a.art)}: ${name}`;
}

function Zusammenfassung({ a, t, sprache }: { a: Antrag; t: T; sprache: string }) {
  return (
    <dl className="dl">
      {FELDER[a.art]
        .filter((f) => a.daten[f.k] !== undefined && a.daten[f.k] !== "" && f.k !== "ou_id")
        .map((f) => (
          <div className="dl-paar" key={f.k}>
            <dt>{t("antrag.f_" + f.k)}</dt>
            <dd className={f.art === "text" ? "notiz-text" : undefined}>
              {f.art === "haken"
                ? a.daten[f.k]
                  ? t("antrag.ja")
                  : t("antrag.nein")
                : f.art === "datum"
                  ? tag(a.daten[f.k], sprache)
                  : f.k === "wie_konto" && a.daten.wie_name
                    ? `${a.daten.wie_name} (${a.daten.wie_konto})`
                    : String(a.daten[f.k])}
            </dd>
          </div>
        ))}
      {typeof a.daten.ou === "string" && a.daten.ou && (
        <div className="dl-paar">
          <dt>{t("antrag.f_ou_id")}</dt>
          <dd>{ouPfad(a.daten.ou)}</dd>
        </div>
      )}
    </dl>
  );
}

export function Antraege({ mandant, rolle }: { mandant: string; rolle: string }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const bearbeitet = rolle === "admin" || rolle === "verwalter";
  const [liste, setListe] = useState<Antrag[] | null>(null);
  const [filter, setFilter] = useState(() => new URLSearchParams(window.location.search).get("status") ?? (bearbeitet ? "offen" : ""));
  const [neu, setNeu] = useState<Antrag["art"] | "">("");
  const [antwort, setAntwort] = useState<Record<string, string>>({});
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const laden = useCallback(async () => {
    const r = await api<{ antraege: Antrag[] }>("GET", `/api/v1/antraege/${mandant}${filter ? "?status=" + filter : ""}`);
    // Was die angemeldete Person selbst tun muss, steht oben.
    setListe([...r.antraege.filter((a) => a.handeln), ...r.antraege.filter((a) => !a.handeln)]);
  }, [mandant, filter]);
  useEffect(() => {
    ausfuehren(laden);
  }, [laden, ausfuehren]);
  const entscheiden = (a: Antrag, status: "erledigt" | "abgelehnt") =>
    ausfuehren(async () => {
      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/entscheiden`, { status, antwort: antwort[a.id] ?? "" });
      await laden();
    }, t("antrag.ok_" + status));
  return (
    <div className="seite">
      <BesitzAnfragen mandant={mandant} />
      <RezertLeitung mandant={mandant} />
      <Rechteantraege mandant={mandant} />
      <section className="panel">
        <div className="kopfzeile">
          <h2>{bearbeitet ? t("antrag.titel_bearbeiten") : t("antrag.titel_meine")}</h2>
          <div className="reihe">
            {bearbeitet && (
              <select aria-label={t("antrag.filter")} value={filter} onChange={(e) => setFilter(e.target.value)}>
                <option value="offen">{t("antrag.status_offen")}</option>
                <option value="">{t("antrag.alle")}</option>
                <option value="bei_leitung">{t("antrag.status_bei_leitung")}</option>
                <option value="rueckfrage">{t("antrag.status_rueckfrage")}</option>
                <option value="angenommen">{t("antrag.status_angenommen")}</option>
                <option value="erledigt">{t("antrag.status_erledigt")}</option>
                <option value="abgelehnt">{t("antrag.status_abgelehnt")}</option>
              </select>
            )}
            {(["eintritt", "austritt", "aenderung"] as const).map((art) => (
              <button key={art} type="button" className={"klein" + (neu === art ? " voll" : "")} onClick={() => setNeu(neu === art ? "" : art)}>
                {t("antrag.neu_" + art)}
              </button>
            ))}
          </div>
        </div>
        <p className="leise">{bearbeitet ? t("antrag.text_bearbeiten") : t("antrag.text_meine")}</p>
        {anzeige}
      </section>
      {neu && (
        <AntragFormular
          key={neu}
          mandant={mandant}
          art={neu}
          onFertig={() => {
            setNeu(bearbeitet ? "" : neu);
            ausfuehren(laden, t("antrag.ok_gestellt"));
          }}
        />
      )}
      {liste && liste.length === 0 && (
        <section className="panel leer">
          <p>{t("antrag.leer")}</p>
        </section>
      )}
      {liste?.some((a) => a.handeln) && (
        <section className="panel zu-erledigen">
          <h2>{t("antrag.zu_erledigen")}</h2>
          <p className="leise">{t("antrag.zu_erledigen_text")}</p>
        </section>
      )}
      {liste?.map((a) => (
        <section className={"panel antrag" + (a.handeln ? " hervor" : "")} key={a.id}>
          <div className="kopfzeile">
            <h3>
              <span className="leise mono">#{a.nummer}</span> {titelAntrag(a, t)}
            </h3>
            <div className="zst-liste">
              {eilig(a.daten.beginn) && a.art === "eintritt" && ["bei_leitung", "offen", "rueckfrage", "angenommen"].includes(a.status) && <Eilig t={t} />}
              <ZustandAntrag status={a.status} t={t} />
            </div>
          </div>
          <p className="leise klein-text">
            {t("antrag.gestellt_von", a.von || "–", datum(a.erstellt_am, sprache))}
            {a.bearbeitet_am && " · " + t("antrag.bearbeitet_von", a.bearbeiter || "–", datum(a.bearbeitet_am, sprache))}
          </p>
          <Zusammenfassung a={a} t={t} sprache={sprache} />
          {(a.mitteilung_id || (a.positionen ?? 0) > 0) && (
            <div className="reihe">
              <a
                className={"knopf" + (a.handeln || (bearbeitet && ["offen", "angenommen"].includes(a.status)) ? " voll" : "")}
                href={adresse("/antraege/" + a.id)}
                onClick={(e) => (e.preventDefault(), navigiere("/antraege/" + a.id))}
              >
                {a.handeln ? t("antrag.bearbeiten_leitung") : t("antrag.oeffnen")}
              </a>
              {a.zustaendig && a.status === "bei_leitung" && (
                <span className="leise klein-text">{t("antrag.liegt_bei", a.zustaendig_person || ouPfad(a.zustaendig))}</span>
              )}
            </div>
          )}
          {!a.mitteilung_id && a.status === "offen" && bearbeitet && a.art === "eintritt" && <AbgleichLaden mandant={mandant} id={a.id} />}
          {a.antwort && !a.mitteilung_id && (
            <p className="hinweis-text">
              {t("antrag.antwort")}: {a.antwort}
            </p>
          )}
          {!a.mitteilung_id && (a.status === "offen" || a.status === "angenommen") && bearbeitet && (
            <div className="stapel">
              <div className="reihe">
                {a.art === "eintritt" && a.status === "offen" && !a.positionen && (
                  <button
                    type="button"
                    className="knopf voll"
                    onClick={() =>
                      ausfuehren(async () => {
                        await api("POST", `/api/v1/antraege/${mandant}/${a.id}/annehmen`, { positionen: [], antwort: antwort[a.id] ?? "" });
                        await laden();
                      }, t("vorgang.ok_angenommen"))
                    }
                  >
                    {t("vorgang.annehmen")}
                  </button>
                )}
                {a.art === "eintritt" && a.status === "angenommen" && (
                  <button type="button" className="knopf voll" onClick={() => navigiere("/eintritt?antrag=" + a.id)}>
                    {t("antrag.konto_anlegen")}
                  </button>
                )}
                {a.art !== "eintritt" && (
                  <button
                    type="button"
                    className="knopf voll"
                    onClick={() => navigiere("/konten?" + new URLSearchParams({ q: String(a.daten.anmeldename || a.daten.name || "") }))}
                  >
                    {t("antrag.konto_suchen")}
                  </button>
                )}
              </div>
              <label className="feld">
                <span>{t("antrag.antwort")}</span>
                <input value={antwort[a.id] ?? ""} maxLength={1000} onChange={(e) => setAntwort({ ...antwort, [a.id]: e.target.value })} />
              </label>
              <div className="reihe">
                {(a.art !== "eintritt" || a.status === "angenommen") && (
                  <button type="button" className="knopf" onClick={() => entscheiden(a, "erledigt")}>
                    {t("antrag.erledigt")}
                  </button>
                )}
                {a.status === "offen" && (
                  <button
                    type="button"
                    className="knopf"
                    onClick={() =>
                      (antwort[a.id] ?? "").trim()
                        ? ausfuehren(async () => {
                            await api("POST", `/api/v1/antraege/${mandant}/${a.id}/rueckfrage`, { text: antwort[a.id] });
                            await laden();
                          }, t("vorgang.ok_rueckfrage"))
                        : ausfuehren(async () => {
                            throw new Error(t("antrag.grund_noetig"));
                          })
                    }
                  >
                    {t("vorgang.rueckfrage")}
                  </button>
                )}
                <button
                  type="button"
                  className="knopf gefahr"
                  onClick={() =>
                    (antwort[a.id] ?? "").trim()
                      ? fragen(t("antrag.frage_ablehnen", titelAntrag(a, t)), t("antrag.ablehnen"), () => entscheiden(a, "abgelehnt"))
                      : ausfuehren(async () => {
                          throw new Error(t("antrag.grund_noetig"));
                        })
                  }
                >
                  {t("antrag.ablehnen")}
                </button>
              </div>
            </div>
          )}
          {a.status === "rueckfrage" && a.eigener && (
            <div className="stapel">
              <label className="feld">
                <span>{t("vorgang.antwort_auf_rueckfrage")}</span>
                <input value={antwort[a.id] ?? ""} maxLength={2000} onChange={(e) => setAntwort({ ...antwort, [a.id]: e.target.value })} />
              </label>
              <div className="reihe">
                <button
                  type="button"
                  className="knopf voll"
                  onClick={() =>
                    ausfuehren(async () => {
                      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/antworten`, { text: antwort[a.id] ?? "" });
                      await laden();
                    }, t("vorgang.ok_eingereicht"))
                  }
                >
                  {t("vorgang.antworten")}
                </button>
              </div>
            </div>
          )}
          {a.status === "offen" && a.eigener && (
            <div className="reihe">
              <button
                type="button"
                className="klein"
                onClick={() =>
                  fragen(t("antrag.frage_zurueck"), t("antrag.zurueckziehen"), () =>
                    ausfuehren(async () => {
                      await api("POST", `/api/v1/antraege/${mandant}/${a.id}/zurueckziehen`, {});
                      await laden();
                    }),
                  )
                }
              >
                {t("antrag.zurueckziehen")}
              </button>
            </div>
          )}
        </section>
      ))}
      {element}
    </div>
  );
}

interface AngebotEintrag {
  id: string;
  herkunft: "katalog" | "postfach";
  art: string;
  name: string;
  beschreibung?: string;
  einheit: string;
}

interface Kollege {
  id: string;
  name: string;
  anmeldename: string;
  titel?: string;
  abteilung?: string;
  einheit?: string;
  deaktiviert?: boolean;
}

const ARTEN = ["laufwerk", "postfach", "programm", "verteiler", "sonstiges"];

/** „Rechte wie bei“ und Berechtigungsanträge: Vorschläge aus dem Verzeichnis beim Tippen. */
export function KollegeWaehlen({
  mandant,
  wert,
  name,
  onWahl,
  listeId = "kollegen-liste",
  label,
}: {
  mandant: string;
  wert: string;
  name: string;
  onWahl: (anmeldename: string, name: string, id?: string) => void;
  listeId?: string;
  label?: string;
}) {
  const t = useT();
  const [text, setText] = useState(name || wert);
  const [liste, setListe] = useState<Kollege[]>([]);
  const [offen, setOffen] = useState(false);
  const [aktiv, setAktiv] = useState(-1);
  useEffect(() => {
    const q = text.trim();
    if (q.length < 2 || q === name) {
      setListe([]);
      return;
    }
    let ab = false;
    const z = setTimeout(() => {
      api<{ kollegen: Kollege[] }>("GET", `/api/v1/antraege/${mandant}/kollegen?q=${encodeURIComponent(q)}`)
        .then((r) => {
          if (!ab) {
            setListe(r.kollegen);
            setAktiv(-1);
          }
        })
        .catch(() => !ab && setListe([]));
    }, 250);
    return () => {
      ab = true;
      clearTimeout(z);
    };
  }, [text, mandant, name]);
  const waehle = (k: Kollege) => {
    setText(k.name);
    setOffen(false);
    setListe([]);
    onWahl(k.anmeldename, k.name, k.id);
  };
  const id = listeId;
  return (
    <div className="vorschlag">
      <input
        role="combobox"
        aria-label={label}
        aria-expanded={offen && liste.length > 0}
        aria-controls={id}
        aria-autocomplete="list"
        aria-activedescendant={aktiv >= 0 ? id + "-" + aktiv : undefined}
        autoComplete="off"
        maxLength={128}
        placeholder={t("antrag.wie_konto_tippen")}
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          setOffen(true);
          // Freitext bleibt möglich (Anmeldename), bis ein Vorschlag gewählt ist.
          onWahl(e.target.value.trim(), "");
        }}
        onFocus={() => setOffen(true)}
        onBlur={() => setTimeout(() => setOffen(false), 150)}
        onKeyDown={(e) => {
          if (!liste.length) return;
          if (e.key === "ArrowDown") (e.preventDefault(), setAktiv((aktiv + 1) % liste.length), setOffen(true));
          else if (e.key === "ArrowUp") (e.preventDefault(), setAktiv((aktiv - 1 + liste.length) % liste.length));
          else if (e.key === "Enter" && liste[aktiv]) (e.preventDefault(), waehle(liste[aktiv]!));
          else if (e.key === "Escape") setOffen(false);
        }}
      />
      {offen && liste.length > 0 && (
        <ul className="vorschlag-liste" role="listbox" id={id}>
          {liste.map((k, i) => (
            <li
              key={k.anmeldename}
              id={id + "-" + i}
              role="option"
              aria-selected={i === aktiv}
              className={i === aktiv ? "aktiv" : undefined}
              onMouseDown={(e) => (e.preventDefault(), waehle(k))}
            >
              <strong>{k.name}</strong> <span className="leise">({k.anmeldename})</span>
              {(k.titel || k.abteilung || k.einheit) && (
                <small className="leise"> · {[k.titel, k.abteilung, k.einheit].filter(Boolean).join(" · ")}</small>
              )}
              {k.deaktiviert && <small className="leise"> · {t("antrag.deaktiviert")}</small>}
            </li>
          ))}
        </ul>
      )}
      {name && wert && <small className="leise">{t("antrag.wie_konto_gewaehlt", name, wert)}</small>}
    </div>
  );
}

function AntragFormular({ mandant, art, onFertig }: { mandant: string; art: Antrag["art"]; onFertig: () => void }) {
  const t = useT();
  const [d, setD] = useState<Record<string, string | boolean>>(art === "austritt" ? { gruppen_entfernen: true } : {});
  const [ziele, setZiele] = useState<{ ou_id: string; dn: string }[]>([]);
  const [angebot, setAngebot] = useState<AngebotEintrag[]>([]);
  const [gewaehlt, setGewaehlt] = useState<Set<string>>(new Set());
  const { ausfuehren, anzeige } = useMeldung(t);
  useEffect(() => {
    if (art !== "eintritt") return;
    api<{ ziele: { ou_id: string; dn: string }[] }>("GET", `/api/v1/antraege/${mandant}/ziele`)
      .then((r) => {
        setZiele(r.ziele);
        // Leitet jemand genau eine Einheit, ist sie vorgewählt.
        if (r.ziele.length === 1) setD((x) => ({ ...x, ou_id: x.ou_id ?? r.ziele[0]!.ou_id }));
      })
      .catch(() => setZiele([]));
    api<{ angebot: AngebotEintrag[] }>("GET", `/api/v1/antraege/${mandant}/angebot`)
      .then((r) => setAngebot(r.angebot))
      .catch(() => setAngebot([]));
  }, [mandant, art]);
  // Nur, was unter der gewählten Einheit liegt; ohne Wahl alles Angebotene.
  const ziel = ziele.find((z) => z.ou_id === d.ou_id)?.dn ?? "";
  const unter = (dn: string, basis: string) => {
    const a = dn.toLowerCase().replace(/\s*,\s*/g, ","),
      b = basis.toLowerCase().replace(/\s*,\s*/g, ",");
    return a === b || a.endsWith("," + b) || b.endsWith("," + a);
  };
  const sichtbar = angebot.filter((e) => !ziel || unter(e.einheit, ziel));
  const gruppen = ARTEN.map((a) => ({ art: a, eintraege: sichtbar.filter((e) => (e.herkunft === "postfach" ? "postfach" : ARTEN.includes(e.art) ? e.art : "sonstiges") === a) })).filter(
    (g) => g.eintraege.length > 0,
  );
  const mitListe = art === "eintritt" && angebot.length > 0;
  return (
    <form
      className="panel formular"
      onSubmit={(e) => {
        e.preventDefault();
        const daten: Record<string, string | boolean> = {};
        for (const [k, v] of Object.entries(d)) if (v !== "") daten[k] = v;
        if (typeof daten.ou_id === "string") daten.ou = ziele.find((z) => z.ou_id === daten.ou_id)?.dn ?? "";
        const positionen = art === "eintritt" ? [...gewaehlt].filter((id) => sichtbar.some((x) => x.id === id)) : [];
        ausfuehren(async () => {
          await api("POST", `/api/v1/antraege/${mandant}`, { art, daten, ...(positionen.length ? { positionen } : {}) });
          setD({});
          setGewaehlt(new Set());
          onFertig();
        });
      }}
    >
      <h2>{t("antrag.neu_" + art)}</h2>
      <div className="raster-2">
        {FELDER[art]
          .filter((f) => f.art !== "text" && f.art !== "haken")
          .map((f) => (
            <label className="feld" key={f.k}>
              <span>
                {t("antrag.f_" + f.k)}
                {f.pflicht && " *"}
              </span>
              {f.art === "ou" ? (
                <select value={String(d[f.k] ?? "")} onChange={(e) => setD({ ...d, [f.k]: e.target.value })}>
                  <option value="">{t("antrag.ou_egal")}</option>
                  {ziele.map((z) => (
                    <option key={z.ou_id} value={z.ou_id}>
                      {ouPfad(z.dn)}
                    </option>
                  ))}
                </select>
              ) : f.k === "wie_konto" && art === "eintritt" ? (
                <KollegeWaehlen
                  mandant={mandant}
                  wert={String(d.wie_konto ?? "")}
                  name={String(d.wie_name ?? "")}
                  onWahl={(login, name) => setD((x) => ({ ...x, wie_konto: login, wie_name: name }))}
                />
              ) : (
                <input
                  type={f.art === "datum" ? "date" : "text"}
                  required={f.pflicht}
                  maxLength={128}
                  value={String(d[f.k] ?? "")}
                  onChange={(e) => setD({ ...d, [f.k]: e.target.value })}
                />
              )}
            </label>
          ))}
      </div>
      {mitListe && (
        <div className="stapel">
          <h3>{t("antrag.zugriffe_waehlen")}</h3>
          <p className="leise klein-text">{t("antrag.zugriffe_waehlen_text")}</p>
          {gruppen.length === 0 && <p className="hinweis-text">{t("antrag.zugriffe_keine")}</p>}
          {gruppen.map((g) => (
            <fieldset className="haken-gruppe senkrecht" key={g.art}>
              <legend>{t("katalog.art_" + g.art)}</legend>
              {g.eintraege.map((e) => (
                <label className="haken-feld" key={e.id}>
                  <input
                    type="checkbox"
                    checked={gewaehlt.has(e.id)}
                    onChange={(x) => {
                      const n = new Set(gewaehlt);
                      if (x.target.checked) n.add(e.id);
                      else n.delete(e.id);
                      setGewaehlt(n);
                    }}
                  />
                  <span>
                    {e.name}
                    {e.beschreibung && <small className="leise"> · {e.beschreibung}</small>}
                  </span>
                </label>
              ))}
            </fieldset>
          ))}
        </div>
      )}
      {FELDER[art]
        .filter((f) => f.art === "text")
        .map((f) => (
          <label className="feld" key={f.k}>
            <span>
              {t(f.k === "gruppen" && mitListe ? "antrag.f_gruppen_weitere" : "antrag.f_" + f.k)}
              {f.pflicht && " *"}
            </span>
            <textarea rows={3} maxLength={1000} required={f.pflicht} value={String(d[f.k] ?? "")} onChange={(e) => setD({ ...d, [f.k]: e.target.value })} />
          </label>
        ))}
      {FELDER[art]
        .filter((f) => f.art === "haken")
        .map((f) => (
          <label className="haken-feld" key={f.k}>
            <input type="checkbox" checked={!!d[f.k]} onChange={(e) => setD({ ...d, [f.k]: e.target.checked })} />
            <span>{t("antrag.f_" + f.k)}</span>
          </label>
        ))}
      {anzeige}
      <div className="reihe">
        <button className="knopf voll">{t("antrag.absenden")}</button>
      </div>
    </form>
  );
}

/** Abweichungen von der Vorlage, für Verwalter (braucht das Verzeichnis). */
function AbgleichLaden({ mandant, id }: { mandant: string; id: string }) {
  const t = useT();
  const [a, setA] = useState<Abgleich | null>(null);
  useEffect(() => {
    api<Abgleich>("GET", `/api/v1/antraege/${mandant}/${id}/abgleich`)
      .then(setA)
      .catch(() => setA(null));
  }, [mandant, id]);
  return a ? <AbgleichListe a={a} t={t} /> : null;
}
