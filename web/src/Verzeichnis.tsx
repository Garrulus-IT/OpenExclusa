// SPDX-License-Identifier: AGPL-3.0-only

// Kontenverwaltung im Active Directory: Heute, Konten, Neues Konto,
// Organisation und die Einstellungen (Anbindung, Freigaben, Rechteprüfung).
// Alle Texte kommen aus dem Katalog (internal/i18n).

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api, ApiError } from "./api";
import { navigiere } from "./App";
import type { Antrag } from "./Antraege";
import { HeuteMitteilungen } from "./Mitteilungen";
import { adresse } from "./basis";
import { datum, useT, useTexte, type T } from "./texte";
import { OUDetail } from "./Struktur";
import { Namensregel, Vorgaenge, WechselFormular } from "./Lebenszyklus";
import {
  Bestaetigungen,
  OhneAntrag,
  SicherheitEinstellungen,
} from "./Sicherheit";
import {
  DienstleisterVerwaltung,
  OffeneAuftraege,
  PostfachZugriff,
} from "./Auftraege";
import { Personenakte } from "./Personenakte";
import { AnbindungenVerwaltung, KontoProtokolle } from "./Protokolle";
import { MailDomaenen, SchutzEinstellungen } from "./Schutz";
import { RollenUndGruppen } from "./Rollen";
import { GruppenWege } from "./Gruppen";
import { useFrage, useMeldung } from "./Verwaltung";

export interface AdKonto {
  id: string;
  dn: string;
  ou: string;
  anmeldename: string;
  upn?: string;
  name: string;
  vorname?: string;
  nachname?: string;
  mail?: string;
  titel?: string;
  abteilung?: string;
  telefon?: string;
  beschreibung?: string;
  buero?: string;
  mobil?: string;
  kennwort_laeuft_ab?: string;
  vorgesetzt?: string;
  deaktiviert: boolean;
  gesperrt: boolean;
  gesperrt_seit?: string;
  kennwort_gesetzt?: string;
  kennwort_aendern: boolean;
  kennwort_laeuft_nie_ab: boolean;
  letzte_anmeldung?: string;
  laeuft_ab?: string;
  angelegt?: string;
  gruppen?: string[];
  geschuetzt: boolean;
  schutzgrund?: string;
}

export interface Freigabe {
  id: string;
  ou_id: string;
  dn: string;
  modus: "lesen" | "schreiben";
  gefunden: boolean;
  /** CN=Users oder CN=Builtin. */
  warnung?: "users" | "builtin";
}

interface AdStatus {
  rolle: "admin" | "verwalter" | "leser";
  /** Aktionen einer eigenen Rolle (nur bei „leser“). */
  aktionen?: string[] | null;
  eigene_rollen?: string[] | null;
  anbindung?: {
    id: string;
    name: string;
    adresse: string;
    basis: string;
    dienstkonto: string;
  };
  freigaben: Freigabe[];
  verbunden: boolean;
  fehler?: string;
}

export interface OU {
  id: string;
  dn: string;
  name: string;
  art: "ou" | "container";
  /** Standard-Ort: CN=Users oder CN=Builtin (zum Ändern nur mit Bestätigung). */
  besonders?: "users" | "builtin";
}

interface Punkt {
  schluessel: string;
  titel: string;
  bereich: string;
  zustand: "ok" | "fehlt" | "zuviel" | "ungeprueft";
  hinweis?: string;
}

interface Bericht {
  dienstkonto: string;
  privilegiert?: string;
  punkte: Punkt[];
  schreiben_gesperrt: boolean;
}

/** Erster Bestandteil eines DN, lesbar („OU=Test,…“ → „Test“). */
export function rdn(dn: string): string {
  const m = /^[A-Za-z]+=((?:\\.|[^,])*)/.exec(dn);
  return m ? (m[1] ?? "").replace(/\\(.)/g, "$1") : dn;
}

/** Pfad einer OU ohne Domänenteil: „Beispiel › Mitarbeitende › Verwaltung“. */
export function ouPfad(dn: string): string {
  const teile: string[] = [];
  const re = /([A-Za-z]+)=((?:\\.|[^,])*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(dn))) {
    if ((m[1] ?? "").toUpperCase() !== "DC")
      teile.push((m[2] ?? "").replace(/\\(.)/g, "$1"));
  }
  return teile.reverse().join(" › ");
}

function domaene(basis: string): string {
  return [...basis.matchAll(/DC=([^,]+)/gi)].map((m) => m[1]).join(".");
}

/** Zustand eines Kontos als Form mit Wort (nie nur Farbe). */
function KontoZustand({ k, t }: { k: AdKonto; t: T }) {
  const z: [string, string][] = [];
  if (k.geschuetzt) z.push(["geschuetzt", t("ad.z_geschuetzt")]);
  if (k.gesperrt) z.push(["krit", t("ad.z_gesperrt")]);
  if (k.deaktiviert) z.push(["aus", t("ad.z_deaktiviert")]);
  if (!k.gesperrt && !k.deaktiviert) z.push(["ok", t("ad.z_aktiv")]);
  if (k.kennwort_aendern) z.push(["warn", t("ad.z_kennwort_aendern")]);
  return (
    <span className="zst-liste">
      {z.map(([f, text]) => (
        <span key={f} className={"zst ad-" + f}>
          <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
            {f === "ok" && <circle cx="6" cy="6" r="5" />}
            {f === "krit" && <path d="M3.5 1h5L11 3.5v5L8.5 11h-5L1 8.5v-5z" />}
            {f === "warn" && <path d="M6 1l5 10H1z" />}
            {f === "aus" && (
              <circle cx="6" cy="6" r="4.2" fill="none" strokeWidth="1.6" />
            )}
            {f === "geschuetzt" && <path d="M6 0.8l5.2 5.2L6 11.2 0.8 6z" />}
          </svg>
          {text}
        </span>
      ))}
    </span>
  );
}

export function useStatus(mandant: string, pruefen = false) {
  const [status, setStatus] = useState<AdStatus | null>(null);
  const [fehler, setFehler] = useState("");
  const laden = useCallback(async () => {
    try {
      setStatus(
        await api<AdStatus>(
          "GET",
          `/api/v1/ad/${mandant}${pruefen ? "?pruefen=1" : ""}`,
        ),
      );
      setFehler("");
    } catch (e) {
      setFehler(e instanceof ApiError ? e.message : String(e));
    }
  }, [mandant, pruefen]);
  useEffect(() => {
    if (mandant) laden();
  }, [mandant, laden]);
  return { status, fehler, laden };
}

export function Einrichten({ status, t }: { status: AdStatus; t: T }) {
  if (status.anbindung && status.freigaben.length > 0) return null;
  return (
    <section className="panel hinweis-panel">
      <h2>{t("ad.einrichten_titel")}</h2>
      <ol className="schritte-liste">
        <li className={status.anbindung ? "erledigt" : ""}>
          {t("ad.einrichten_1")}
        </li>
        <li className={status.anbindung ? "erledigt" : ""}>
          {t("ad.einrichten_2")}
        </li>
        <li className={status.freigaben.length ? "erledigt" : ""}>
          {t("ad.einrichten_3")}
        </li>
      </ol>
      {status.rolle === "admin" ? (
        <p>
          <a
            className="knopf voll"
            href={adresse("/verwaltung/ad")}
            onClick={(e) => (e.preventDefault(), navigiere("/verwaltung/ad"))}
          >
            {t("ad.einrichten_los")}
          </a>
        </p>
      ) : (
        <p className="leise">{t("ad.einrichten_admin")}</p>
      )}
    </section>
  );
}

// --- Heute ------------------------------------------------------------------

export function Heute({ mandant, name }: { mandant: string; name: string }) {
  const t = useT();
  const sprache = useTexte().sprache;
  const { status, fehler } = useStatus(mandant, true);
  const [gesperrt, setGesperrt] = useState<AdKonto[] | null>(null);
  const [deaktiviert, setDeaktiviert] = useState<number | null>(null);
  const [bald, setBald] = useState<{ ablauf: AdKonto[]; kennwort: AdKonto[] }>({
    ablauf: [],
    kennwort: [],
  });
  const [bericht, setBericht] = useState<Bericht | null>(null);
  const [offen, setOffen] = useState<number | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  const laden = useCallback(async () => {
    const [g, d, alle] = await Promise.all([
      api<{ konten: AdKonto[] }>(
        "GET",
        `/api/v1/ad/${mandant}/konten?gesperrt=1`,
      ),
      api<{ konten: AdKonto[] }>(
        "GET",
        `/api/v1/ad/${mandant}/konten?deaktiviert=1`,
      ),
      api<{ konten: AdKonto[] }>("GET", `/api/v1/ad/${mandant}/konten`),
    ]);
    setGesperrt(g.konten);
    setDeaktiviert(d.konten.length);
    const jetzt = Date.now();
    const in_ = (iso: string | undefined, tage: number) =>
      !!iso &&
      new Date(iso).getTime() > jetzt &&
      new Date(iso).getTime() < jetzt + tage * 864e5;
    setBald({
      ablauf: alle.konten.filter((k) => !k.deaktiviert && in_(k.laeuft_ab, 30)),
      kennwort: alle.konten.filter(
        (k) => !k.deaktiviert && in_(k.kennwort_laeuft_ab, 14),
      ),
    });
  }, [mandant]);
  useEffect(() => {
    if (!status?.anbindung || !status.verbunden || !status.freigaben.length)
      return;
    ausfuehren(laden);
    if (status.rolle !== "leser") {
      api<Bericht>("GET", `/api/v1/ad/${mandant}/rechte`)
        .then(setBericht)
        .catch(() => setBericht(null));
      api<{ antraege: unknown[] }>(
        "GET",
        `/api/v1/antraege/${mandant}?status=offen`,
      )
        .then((r) => setOffen(r.antraege.length))
        .catch(() => setOffen(null));
    }
  }, [status, mandant, laden, ausfuehren]);
  if (fehler) return <p className="meldung fehler">{fehler}</p>;
  if (!status) return <p>{t("verw.laedt")}</p>;
  const zuviel =
    bericht?.punkte.filter((p) => p.zustand === "zuviel").length ?? 0;
  const fehlt =
    bericht?.punkte.filter((p) => p.zustand === "fehlt").length ?? 0;
  return (
    <div className="seite breit">
      <section className="panel willkommen">
        <h2>{t("ad.heute_titel")}</h2>
        <p>{t("ad.heute_text", name, t("konten.rolle_" + status.rolle))}</p>
      </section>
      <Einrichten status={status} t={t} />
      {status.anbindung && !status.verbunden && (
        <p className="meldung fehler" role="alert">
          {status.fehler || t("ad.nicht_verbunden")}
        </p>
      )}
      {anzeige}
      {gesperrt && (
        <div className="kacheln">
          <a
            className="kachel"
            href={adresse("/konten?gesperrt=1")}
            onClick={(e) => (
              e.preventDefault(),
              navigiere("/konten?gesperrt=1")
            )}
          >
            <div className="lab">{t("ad.z_gesperrt")}</div>
            <div className="wert">{gesperrt.length}</div>
            <div className="dazu">{t("ad.kachel_gesperrt")}</div>
          </a>
          <a
            className="kachel"
            href={adresse("/konten?deaktiviert=1")}
            onClick={(e) => (
              e.preventDefault(),
              navigiere("/konten?deaktiviert=1")
            )}
          >
            <div className="lab">{t("ad.z_deaktiviert")}</div>
            <div className="wert">{deaktiviert ?? "–"}</div>
            <div className="dazu">{t("ad.kachel_deaktiviert")}</div>
          </a>
          <div className="kachel">
            <div className="lab">{t("ad.freigaben")}</div>
            <div className="wert">{status.freigaben.length}</div>
            <div className="dazu">
              {t(
                "ad.kachel_freigaben",
                status.freigaben.filter((f) => f.modus === "schreiben").length,
              )}
            </div>
          </div>
          {offen !== null && (
            <a
              className="kachel"
              href={adresse("/antraege")}
              onClick={(e) => (e.preventDefault(), navigiere("/antraege"))}
            >
              <div className="lab">{t("antrag.kachel")}</div>
              <div className="wert">{offen}</div>
              <div className="dazu">{t("antrag.kachel_text")}</div>
            </a>
          )}
          {bericht && (
            <a
              className="kachel"
              href={adresse("/verwaltung/ad")}
              onClick={(e) => (e.preventDefault(), navigiere("/verwaltung/ad"))}
            >
              <div className="lab">{t("ad.rechte_titel")}</div>
              <div className="wert">
                {zuviel + fehlt === 0 ? "✓" : zuviel + fehlt}
              </div>
              <div className="dazu">
                {zuviel + fehlt === 0
                  ? t("ad.rechte_ok_kurz")
                  : t("ad.rechte_auffaellig", zuviel, fehlt)}
              </div>
            </a>
          )}
        </div>
      )}
      {(status.rolle === "admin" || status.rolle === "verwalter") && (
        <HeuteMitteilungen mandant={mandant} t={t} />
      )}
      {bericht?.schreiben_gesperrt && (
        <p className="meldung fehler" role="alert">
          {t("ad.schreiben_gesperrt")}
        </p>
      )}
      {status.anbindung && (
        <Bestaetigungen mandant={mandant} rolle={status.rolle} />
      )}
      {status.anbindung && (
        <Vorgaenge mandant={mandant} darf={status.rolle !== "leser"} panel />
      )}
      {status.anbindung && (
        <OffeneAuftraege mandant={mandant} darf={status.rolle !== "leser"} />
      )}
      {gesperrt && gesperrt.length > 0 && (
        <section className="panel">
          <h2>{t("ad.gesperrt_titel")}</h2>
          <KontenTabelle konten={gesperrt} t={t} sprache={sprache} />
        </section>
      )}
      {bald.ablauf.length > 0 && (
        <section className="panel">
          <h2>{t("ad.bald_ablauf", bald.ablauf.length)}</h2>
          <KontenTabelle konten={bald.ablauf} t={t} sprache={sprache} />
        </section>
      )}
      {bald.kennwort.length > 0 && (
        <section className="panel">
          <h2>{t("ad.bald_kennwort", bald.kennwort.length)}</h2>
          <KontenTabelle konten={bald.kennwort} t={t} sprache={sprache} />
        </section>
      )}
      {status.anbindung && status.rolle !== "leser" && (
        <OhneAntrag mandant={mandant} />
      )}
    </div>
  );
}

function KontenTabelle({
  konten,
  t,
  sprache,
  gewaehlt,
}: {
  konten: AdKonto[];
  t: T;
  sprache: string;
  gewaehlt?: string;
}) {
  return (
    <div className="tabelle-rahmen">
      <table className="daten">
        <thead>
          <tr>
            <th>{t("ad.name")}</th>
            <th>{t("ad.anmeldename")}</th>
            <th>{t("ad.ou")}</th>
            <th>{t("ad.zustand")}</th>
            <th>{t("ad.letzte_anmeldung")}</th>
          </tr>
        </thead>
        <tbody>
          {konten.map((k) => (
            <tr
              key={k.id}
              aria-current={gewaehlt === k.id ? "true" : undefined}
            >
              <td>
                <a
                  href={adresse("/konten/" + k.id)}
                  onClick={(e) => (
                    e.preventDefault(),
                    navigiere("/konten/" + k.id + window.location.search)
                  )}
                >
                  {k.name || k.anmeldename}
                </a>
              </td>
              <td className="mono">{k.anmeldename}</td>
              <td>{ouPfad(k.ou)}</td>
              <td>
                <KontoZustand k={k} t={t} />
              </td>
              <td>
                {k.letzte_anmeldung ? datum(k.letzte_anmeldung, sprache) : "–"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// --- Konten -----------------------------------------------------------------

export function KontenSeite({
  mandant,
  pfad,
}: {
  mandant: string;
  pfad: string;
}) {
  const t = useT();
  const sprache = useTexte().sprache;
  const { status, fehler } = useStatus(mandant);
  const such = new URLSearchParams(window.location.search);
  const [q, setQ] = useState(such.get("q") ?? "");
  const [nurGesperrt, setNurGesperrt] = useState(such.get("gesperrt") === "1");
  const [nurDeaktiviert, setNurDeaktiviert] = useState(
    such.get("deaktiviert") === "1",
  );
  const [konten, setKonten] = useState<AdKonto[] | null>(null);
  const [hinweis, setHinweis] = useState("");
  const { ausfuehren, anzeige } = useMeldung(t);
  const id = pfad.split("/")[2] ?? "";
  const laden = useCallback(async () => {
    const p = new URLSearchParams();
    if (q.trim()) p.set("q", q.trim());
    if (nurGesperrt) p.set("gesperrt", "1");
    if (nurDeaktiviert) p.set("deaktiviert", "1");
    const r = await api<{ konten: AdKonto[]; hinweis?: string }>(
      "GET",
      `/api/v1/ad/${mandant}/konten?${p}`,
    );
    setKonten(r.konten);
    setHinweis(r.hinweis ?? "");
  }, [mandant, q, nurGesperrt, nurDeaktiviert]);
  useEffect(() => {
    if (!status?.anbindung) return;
    const z = setTimeout(() => ausfuehren(laden), 250);
    return () => clearTimeout(z);
  }, [status, laden, ausfuehren]);
  if (fehler) return <p className="meldung fehler">{fehler}</p>;
  if (!status) return <p>{t("verw.laedt")}</p>;
  return (
    <div className={"seite breit" + (id ? " mit-detail" : "")}>
      <Einrichten status={status} t={t} />
      {status.anbindung && (
        <div className="spalten-ad">
          <section className="panel">
            <form
              className="filter"
              role="search"
              onSubmit={(e) => (e.preventDefault(), ausfuehren(laden))}
            >
              <label className="feld">
                <span>{t("ad.suchen")}</span>
                <input
                  type="search"
                  value={q}
                  maxLength={100}
                  onChange={(e) => setQ(e.target.value)}
                  placeholder={t("ad.suchen_platzhalter")}
                />
              </label>
              <label className="haken-feld">
                <input
                  type="checkbox"
                  checked={nurGesperrt}
                  onChange={(e) => setNurGesperrt(e.target.checked)}
                />
                <span>{t("ad.nur_gesperrt")}</span>
              </label>
              <label className="haken-feld">
                <input
                  type="checkbox"
                  checked={nurDeaktiviert}
                  onChange={(e) => setNurDeaktiviert(e.target.checked)}
                />
                <span>{t("ad.nur_deaktiviert")}</span>
              </label>
            </form>
            {anzeige}
            {hinweis && <p className="leise">{hinweis}</p>}
            {konten && konten.length === 0 && !hinweis && (
              <p className="leise">{t("ad.keine_treffer")}</p>
            )}
            {konten && konten.length > 0 && (
              <>
                <div className="kopfzeile">
                  <p className="leise klein-text">
                    {t("ad.treffer", konten.length)}
                  </p>
                  <a
                    className="klein"
                    href={adresse(
                      `/api/v1/ad/${mandant}/konten.csv?` +
                        new URLSearchParams({
                          ...(q.trim() ? { q: q.trim() } : {}),
                          ...(nurGesperrt ? { gesperrt: "1" } : {}),
                          ...(nurDeaktiviert ? { deaktiviert: "1" } : {}),
                        }),
                    )}
                    download
                  >
                    {t("ad.export")}
                  </a>
                </div>
                <KontenTabelle
                  konten={konten}
                  t={t}
                  sprache={sprache}
                  gewaehlt={id}
                />
              </>
            )}
          </section>
          {id && (
            <KontoDetail
              key={id}
              mandant={mandant}
              id={id}
              onGeaendert={() => ausfuehren(laden)}
            />
          )}
        </div>
      )}
    </div>
  );
}

export function Einmal({
  kennwort,
  t,
  onZu,
}: {
  kennwort: string;
  t: T;
  onZu: () => void;
}) {
  const [kopiert, setKopiert] = useState(false);
  return (
    <div className="einmal" role="status">
      <p>
        <strong>{t("ad.kennwort_einmal")}</strong>
      </p>
      <p className="mono kennwort-gross">{kennwort}</p>
      <div className="reihe">
        <button
          type="button"
          className="knopf"
          onClick={() => {
            navigator.clipboard?.writeText(kennwort).then(
              () => setKopiert(true),
              () => setKopiert(false),
            );
          }}
        >
          {kopiert ? t("ad.kopiert") : t("ad.kopieren")}
        </button>
        <button type="button" className="knopf" onClick={onZu}>
          {t("ad.verstanden")}
        </button>
      </div>
    </div>
  );
}

function KontoDetail({
  mandant,
  id,
  onGeaendert,
}: {
  mandant: string;
  id: string;
  onGeaendert: () => void;
}) {
  const t = useT();
  const sprache = useTexte().sprache;
  const [d, setD] = useState<{
    konto: AdKonto;
    darf_aendern: boolean;
    grund: string;
    rolle?: string;
    aktionen?: string[] | null;
  } | null>(null);
  const [kennwort, setKennwort] = useState("");
  const [grund, setGrund] = useState("");
  const [pw, setPw] = useState<{ wert: string; wechseln: boolean } | null>(
    null,
  );
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [offen, setOffen] = useState("");
  const [felder, setFelder] = useState<Record<string, string>>({});
  const [ablauf, setAblauf] = useState("");
  const [austritt, setAustritt] = useState({ datum: "", gruppen: true });
  const [vorgangStand, setVorgangStand] = useState(0);
  const [gruppen, setGruppen] = useState<Gruppe[]>([]);
  const [neueGruppe, setNeueGruppe] = useState("");
  const [verlauf, setVerlauf] = useState<
    | {
        zeit: string;
        aktion: string;
        wer: string;
        details: Record<string, unknown>;
      }[]
    | null
  >(null);
  const laden = useCallback(async () => {
    const r = await api<{
      konto: AdKonto;
      darf_aendern: boolean;
      grund: string;
      rolle?: string;
      aktionen?: string[] | null;
    }>("GET", `/api/v1/ad/${mandant}/konten/${id}`);
    setD(r);
    const k = r.konto;
    setFelder({
      titel: k.titel ?? "",
      abteilung: k.abteilung ?? "",
      telefon: k.telefon ?? "",
      mobil: k.mobil ?? "",
      mail: k.mail ?? "",
      buero: k.buero ?? "",
      beschreibung: k.beschreibung ?? "",
    });
    setAblauf(
      k.laeuft_ab
        ? new Date(new Date(k.laeuft_ab).getTime() - 1).toLocaleDateString(
            "sv-SE",
            { timeZone: "Europe/Berlin" },
          )
        : "",
    );
    if (r.darf_aendern && (!r.aktionen || r.aktionen.includes("gruppe"))) {
      api<{ gruppen: Gruppe[] }>("GET", `/api/v1/ad/${mandant}/gruppen`)
        .then((g) => setGruppen(g.gruppen))
        .catch(() => setGruppen([]));
    }
  }, [mandant, id]);
  const ladeVerlauf = useCallback(() => {
    api<{
      verlauf: {
        zeit: string;
        aktion: string;
        wer: string;
        details: Record<string, unknown>;
      }[];
    }>("GET", `/api/v1/ad/${mandant}/konten/${id}/verlauf`)
      .then((r) => setVerlauf(r.verlauf))
      .catch(() => setVerlauf([]));
  }, [mandant, id]);
  const pflege = (
    pfad: string,
    methode: string,
    body: Record<string, unknown>,
    ok?: string,
  ) =>
    ausfuehren(async () => {
      const r = await api<{ konto: AdKonto; bestaetigung?: string }>(
        methode,
        `/api/v1/ad/${mandant}/konten/${id}${pfad ? "/" + pfad : ""}`,
        {
          grund,
          ...body,
        },
      );
      if (r.bestaetigung) {
        setGrund("");
        return t("sicher.wartet");
      }
      setD((alt) => (alt ? { ...alt, konto: r.konto } : alt));
      setGrund("");
      if (verlauf !== null) ladeVerlauf();
      onGeaendert();
    }, ok);
  useEffect(() => {
    ausfuehren(laden);
  }, [laden, ausfuehren]);
  const aktion = (a: string, body: Record<string, unknown> = {}, ok?: string) =>
    ausfuehren(async () => {
      const r = await api<{
        konto: AdKonto;
        kennwort?: string;
        bestaetigung?: string;
      }>("POST", `/api/v1/ad/${mandant}/konten/${id}/${a}`, {
        grund,
        ...body,
      });
      if (r.bestaetigung) {
        setGrund("");
        return t("sicher.wartet");
      }
      setD((alt) => (alt ? { ...alt, konto: r.konto } : alt));
      if (r.kennwort) setKennwort(r.kennwort);
      setGrund("");
      if (verlauf !== null) ladeVerlauf();
      onGeaendert();
    }, ok);
  if (!d)
    return (
      <section className="panel detail">
        {anzeige ?? <p>{t("verw.laedt")}</p>}
      </section>
    );
  const k = d.konto;
  // Eigene Rolle: nur ihre Aktionen. Feste Rollen (aktionen leer) dürfen alles, was das Konto zulässt.
  const eigene = d.aktionen && d.aktionen.length > 0 ? d.aktionen : null;
  const kann = (a: string) =>
    d.darf_aendern && (!d.aktionen || d.aktionen.includes(a));
  const voll = d.darf_aendern && !d.aktionen;
  const zeile = (label: string, wert: ReactNode) =>
    wert ? (
      <div className="dl-paar">
        <dt>{label}</dt>
        <dd>{wert}</dd>
      </div>
    ) : null;
  return (
    <section className="panel detail" aria-labelledby="konto-titel">
      <div className="kopfzeile">
        <h2 id="konto-titel">{k.name || k.anmeldename}</h2>
        <button
          type="button"
          className="knopf leise"
          onClick={() => navigiere("/konten" + window.location.search)}
          aria-label={t("ad.schliessen")}
        >
          ×
        </button>
      </div>
      <KontoZustand k={k} t={t} />
      {anzeige}
      {kennwort && (
        <Einmal kennwort={kennwort} t={t} onZu={() => setKennwort("")} />
      )}
      <dl className="dl">
        {zeile(
          t("ad.anmeldename"),
          <span className="mono">{k.anmeldename}</span>,
        )}
        {zeile(t("ad.upn"), k.upn)}
        {zeile(t("ad.mail"), k.mail)}
        {zeile(t("ad.ou"), ouPfad(k.ou))}
        {zeile(t("ad.titel"), k.titel)}
        {zeile(t("ad.abteilung"), k.abteilung)}
        {zeile(t("ad.telefon"), k.telefon)}
        {zeile(t("ad.mobil"), k.mobil)}
        {zeile(t("ad.buero"), k.buero)}
        {zeile(t("ad.beschreibung"), k.beschreibung)}
        {zeile(t("ad.vorgesetzt"), k.vorgesetzt ? rdn(k.vorgesetzt) : "")}
        {zeile(
          t("ad.gesperrt_seit"),
          k.gesperrt_seit ? datum(k.gesperrt_seit, sprache) : "",
        )}
        {zeile(
          t("ad.kennwort_gesetzt"),
          k.kennwort_aendern
            ? t("ad.z_kennwort_aendern")
            : k.kennwort_gesetzt
              ? datum(k.kennwort_gesetzt, sprache)
              : "",
        )}
        {zeile(
          t("ad.kennwort_laeuft_ab"),
          k.kennwort_laeuft_ab
            ? datum(k.kennwort_laeuft_ab, sprache)
            : k.kennwort_laeuft_nie_ab
              ? t("ad.nie")
              : "",
        )}
        {zeile(
          t("ad.letzte_anmeldung"),
          k.letzte_anmeldung ? datum(k.letzte_anmeldung, sprache) : t("ad.nie"),
        )}
        {zeile(
          t("ad.laeuft_ab"),
          k.laeuft_ab ? datum(k.laeuft_ab, sprache) : "",
        )}
        {zeile(t("ad.angelegt"), k.angelegt ? datum(k.angelegt, sprache) : "")}
      </dl>
      <h3>{t("ad.gruppen", k.gruppen?.length ?? 0)}</h3>
      <ul className="gruppen-liste">
        {(k.gruppen ?? []).map((g) => {
          const frei = gruppen.find(
            (x) => x.dn.toLowerCase() === g.toLowerCase(),
          );
          return (
            <li key={g} title={g}>
              {rdn(g)}
              {kann("gruppe") && frei && (
                <button
                  type="button"
                  className="mini"
                  aria-label={t("ad.gruppe_weg", rdn(g))}
                  onClick={() =>
                    pflege(
                      `gruppen`,
                      "POST",
                      { gruppe_id: frei.id, aktion: "weg" },
                      t("ad.ok_gruppe_weg"),
                    )
                  }
                >
                  ×
                </button>
              )}
            </li>
          );
        })}
      </ul>
      {kann("gruppe") && gruppen.length > 0 && (
        <div className="reihe">
          <select
            aria-label={t("ad.gruppe_hinzu")}
            value={neueGruppe}
            onChange={(e) => setNeueGruppe(e.target.value)}
          >
            <option value="">{t("ad.gruppe_waehlen")}</option>
            {gruppen
              .filter(
                (g) =>
                  !(k.gruppen ?? []).some(
                    (x) => x.toLowerCase() === g.dn.toLowerCase(),
                  ),
              )
              .map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
          </select>
          <button
            type="button"
            className="klein"
            disabled={!neueGruppe}
            onClick={() =>
              pflege(
                "gruppen",
                "POST",
                { gruppe_id: neueGruppe, aktion: "hinzu" },
                t("ad.ok_gruppe_hinzu"),
              ).then(() => setNeueGruppe(""))
            }
          >
            {t("ad.gruppe_hinzu")}
          </button>
        </div>
      )}
      <GruppenWege mandant={mandant} kontoId={k.id} />
      <h3>{t("ad.aktionen")}</h3>
      {!d.darf_aendern ? (
        <p className="hinweis-text">{d.grund}</p>
      ) : (
        <>
          <label className="feld">
            <span>{t("ad.grund")}</span>
            <input
              type="text"
              value={grund}
              maxLength={300}
              onChange={(e) => setGrund(e.target.value)}
              placeholder={t("ad.grund_platzhalter")}
            />
          </label>
          <div className="reihe">
            {k.gesperrt && kann("entsperren") && (
              <button
                type="button"
                className="knopf voll"
                onClick={() => aktion("entsperren", {}, t("ad.ok_entsperrt"))}
              >
                {t("ad.entsperren")}
              </button>
            )}
            {kann("kennwort") && (
              <button
                type="button"
                className="knopf"
                onClick={() => setPw({ wert: "", wechseln: true })}
              >
                {t("ad.kennwort_setzen")}
              </button>
            )}
            {k.deaktiviert && kann("aktivieren") && (
              <button
                type="button"
                className="knopf"
                onClick={() => aktion("aktivieren", {}, t("ad.ok_aktiviert"))}
              >
                {t("ad.aktivieren")}
              </button>
            )}
            {!k.deaktiviert && kann("deaktivieren") && (
              <button
                type="button"
                className="knopf gefahr"
                onClick={() =>
                  fragen(
                    t("ad.frage_deaktivieren", k.name || k.anmeldename),
                    t("ad.deaktivieren"),
                    () => aktion("deaktivieren", {}, t("ad.ok_deaktiviert")),
                  )
                }
              >
                {t("ad.deaktivieren")}
              </button>
            )}
          </div>
          <div className="reihe">
            {kann("angaben") && (
              <button
                type="button"
                className="klein"
                onClick={() =>
                  setOffen(offen === "bearbeiten" ? "" : "bearbeiten")
                }
              >
                {t("ad.bearbeiten")}
              </button>
            )}
            {kann("ablauf") && (
              <button
                type="button"
                className="klein"
                onClick={() => setOffen(offen === "ablauf" ? "" : "ablauf")}
              >
                {t("ad.ablauf_setzen")}
              </button>
            )}
            {voll && (
              <>
                <button
                  type="button"
                  className="klein"
                  onClick={() => navigiere("/eintritt?wie=" + k.id)}
                >
                  {t("ad.wie_dieses")}
                </button>
                <button
                  type="button"
                  className="klein"
                  onClick={() => setOffen(offen === "wechsel" ? "" : "wechsel")}
                >
                  {t("leben.wechsel")}
                </button>
                <button
                  type="button"
                  className="klein gefahr"
                  onClick={() =>
                    setOffen(offen === "austritt" ? "" : "austritt")
                  }
                >
                  {t("ad.austritt")}
                </button>
              </>
            )}
          </div>
          {eigene && (
            <p className="leise">
              {t(
                "rollen.konto_hinweis",
                eigene.map((a) => t("rollen.a_" + a)).join(", "),
              )}
            </p>
          )}
          {offen === "wechsel" && (
            <WechselFormular
              mandant={mandant}
              kontoId={k.id}
              ouJetzt={k.ou}
              onAbbrechen={() => setOffen("")}
              onFertig={() => {
                setOffen("");
                setVorgangStand((x) => x + 1);
                void ausfuehren(laden);
                onGeaendert();
              }}
            />
          )}
          {offen === "bearbeiten" && (
            <form
              className="unterpanel"
              onSubmit={(e) => {
                e.preventDefault();
                pflege(
                  "",
                  "PATCH",
                  { felder: felder },
                  t("konto.gespeichert"),
                ).then((ok) => ok && setOffen(""));
              }}
            >
              <div className="raster-2">
                {(
                  [
                    "titel",
                    "abteilung",
                    "telefon",
                    "mobil",
                    "mail",
                    "buero",
                    "beschreibung",
                  ] as const
                ).map((f) => (
                  <label className="feld" key={f}>
                    <span>{t("ad." + f)}</span>
                    <input
                      value={felder[f] ?? ""}
                      maxLength={256}
                      onChange={(e) =>
                        setFelder({ ...felder, [f]: e.target.value })
                      }
                    />
                  </label>
                ))}
              </div>
              <div className="reihe">
                <button className="knopf voll">{t("verw.speichern")}</button>
                <button
                  type="button"
                  className="knopf"
                  onClick={() => setOffen("")}
                >
                  {t("verw.abbrechen")}
                </button>
              </div>
            </form>
          )}
          {offen === "ablauf" && (
            <form
              className="unterpanel"
              onSubmit={(e) => {
                e.preventDefault();
                pflege(
                  "ablauf",
                  "POST",
                  { datum: ablauf },
                  t("konto.gespeichert"),
                ).then((ok) => ok && setOffen(""));
              }}
            >
              <label className="feld">
                <span>{t("ad.ablauf_tag")}</span>
                <input
                  type="date"
                  value={ablauf}
                  onChange={(e) => setAblauf(e.target.value)}
                />
                <small className="leise">{t("ad.ablauf_hinweis")}</small>
              </label>
              <div className="reihe">
                <button className="knopf voll">
                  {ablauf ? t("ad.ablauf_setzen") : t("ad.ablauf_nie")}
                </button>
                <button
                  type="button"
                  className="knopf"
                  onClick={() => setOffen("")}
                >
                  {t("verw.abbrechen")}
                </button>
              </div>
            </form>
          )}
          {offen === "austritt" && (
            <form
              className="unterpanel"
              onSubmit={(e) => {
                e.preventDefault();
                fragen(
                  t(
                    "ad.frage_austritt",
                    k.name || k.anmeldename,
                    austritt.datum || t("ad.heute"),
                  ),
                  t("ad.austritt"),
                  () =>
                    pflege(
                      "austritt",
                      "POST",
                      {
                        datum: austritt.datum,
                        gruppen_entfernen: austritt.gruppen,
                      },
                      austritt.datum && austritt.datum > heute()
                        ? t("leben.ok_austritt_geplant", austritt.datum)
                        : t("ad.ok_austritt"),
                    ).then((ok) => {
                      if (ok) setOffen("");
                      setVorgangStand((x) => x + 1);
                    }),
                );
              }}
            >
              <p className="leise">{t("ad.austritt_text")}</p>
              <label className="feld">
                <span>{t("ad.austritt_tag")}</span>
                <input
                  type="date"
                  value={austritt.datum}
                  onChange={(e) =>
                    setAustritt({ ...austritt, datum: e.target.value })
                  }
                />
              </label>
              <label className="haken-feld">
                <input
                  type="checkbox"
                  checked={austritt.gruppen}
                  onChange={(e) =>
                    setAustritt({ ...austritt, gruppen: e.target.checked })
                  }
                />
                <span>{t("ad.austritt_gruppen")}</span>
              </label>
              <div className="reihe">
                <button className="knopf gefahr">{t("ad.austritt")}</button>
                <button
                  type="button"
                  className="knopf"
                  onClick={() => setOffen("")}
                >
                  {t("verw.abbrechen")}
                </button>
              </div>
            </form>
          )}
          <Vorgaenge
            mandant={mandant}
            kontoId={k.id}
            darf={voll}
            stand={vorgangStand}
          />
          <PostfachZugriff
            mandant={mandant}
            konto={k}
            darf={voll}
            onGeaendert={() => void ausfuehren(laden)}
          />
          <KontoProtokolle
            mandant={mandant}
            kontoId={k.id}
            stand={vorgangStand}
          />
          {(d.rolle === "admin" || d.rolle === "verwalter") && (
            <Personenakte key={k.id} mandant={mandant} kontoId={k.id} />
          )}
          {pw && (
            <form
              className="unterpanel"
              onSubmit={(e) => {
                e.preventDefault();
                aktion(
                  "kennwort",
                  { kennwort: pw.wert, wechseln: pw.wechseln },
                  t("ad.ok_kennwort"),
                ).then((ok) => ok && setPw(null));
              }}
            >
              <label className="feld">
                <span>{t("ad.kennwort_neu")}</span>
                <input
                  type="text"
                  className="mono"
                  autoComplete="off"
                  value={pw.wert}
                  maxLength={128}
                  onChange={(e) => setPw({ ...pw, wert: e.target.value })}
                  placeholder={t("ad.kennwort_leer_vorschlag")}
                />
              </label>
              <label className="haken-feld">
                <input
                  type="checkbox"
                  checked={pw.wechseln}
                  onChange={(e) => setPw({ ...pw, wechseln: e.target.checked })}
                />
                <span>{t("ad.wechseln")}</span>
              </label>
              <div className="reihe">
                <button className="knopf voll">
                  {t("ad.kennwort_setzen")}
                </button>
                <button
                  type="button"
                  className="knopf"
                  onClick={() => setPw(null)}
                >
                  {t("verw.abbrechen")}
                </button>
              </div>
            </form>
          )}
        </>
      )}
      <h3>{t("ad.verlauf")}</h3>
      {verlauf === null ? (
        <button type="button" className="klein" onClick={ladeVerlauf}>
          {t("ad.verlauf_laden")}
        </button>
      ) : verlauf.length === 0 ? (
        <p className="leise">{t("ad.verlauf_leer")}</p>
      ) : (
        <ul className="verlauf-liste">
          {verlauf.map((v, i) => (
            <li key={i}>
              <span className="leise">{datum(v.zeit, sprache)}</span>{" "}
              <strong>
                {t(
                  "ad.akt_" +
                    v.aktion.replace(/^ad\.konto\./, "").replace(/\./g, "_"),
                )}
              </strong>
              {v.wer && <span className="leise"> · {v.wer}</span>}
              {typeof v.details.grund === "string" && (
                <span> · {v.details.grund}</span>
              )}
            </li>
          ))}
        </ul>
      )}
      <p className="leise klein-text mono dn">{k.dn}</p>
      {element}
    </section>
  );
}

// --- Neues Konto (Eintritt) -------------------------------------------------

/** Anmeldename aus Vor- und Nachname: vorname.nachname, ohne Umlaute. */
export function vorschlagLogin(vor: string, nach: string): string {
  const ascii = (s: string) =>
    s
      .toLowerCase()
      .replace(/ä/g, "ae")
      .replace(/ö/g, "oe")
      .replace(/ü/g, "ue")
      .replace(/ß/g, "ss")
      .normalize("NFD")
      .replace(/[̀-ͯ]/g, "")
      .replace(/[^a-z0-9-]+/g, "");
  return [ascii(vor.split(/\s+/)[0] ?? ""), ascii(nach.replace(/\s+/g, "-"))]
    .filter(Boolean)
    .join(".")
    .slice(0, 20);
}

interface Gruppe {
  id: string;
  dn: string;
  name: string;
}

interface Vorlage {
  id: string;
  ou_id: string;
  dn: string;
  gefunden: boolean;
  gruppen: Gruppe[];
  abteilung: string;
  titel: string;
  upn_suffix: string;
  beschreibung: string;
  wechseln: boolean;
  aktiv: boolean;
  gueltig_ab: string;
  gruppen_ohne: Gruppe[];
  /** Die UPN-Endung kennt das Verzeichnis für diese OU nicht (mehr). */
  upn_unzulaessig?: boolean;
}

/** Wirksame Vorlage einer OU an einem Tag (vom Server zusammengeführt). */
export interface WirksameVorlage {
  stichtag: string;
  ebenen: string[];
  gruppen: { id: string; name?: string; dn?: string; herkunft: string }[];
  felder: Record<string, { wert: string; herkunft: string }>;
  wechseln: boolean;
  aktiv: boolean;
  vorhanden: boolean;
}

export interface Abgleich {
  art: string;
  ou?: string;
  gleich?: number;
  zeilen: {
    zeichen: "=" | "+" | "!";
    feld: string;
    antrag?: string;
    vorlage?: string;
    herkunft?: string;
    gruppe_id?: string;
    hinweis?: string;
    position_id?: string;
    entscheidung?: string;
  }[];
}

/** Abweichungen eines Antrags von der Vorlage (= + !). */
export function AbgleichListe({ a, t }: { a: Abgleich; t: T }) {
  return (
    <div className="abgleich">
      <p className="leise">
        {a.zeilen.length === 0 ? t("abgleich.keine") : t("abgleich.titel")}
        {(a.gleich ?? 0) > 0 && " " + t("abgleich.gleich", a.gleich ?? 0)}
      </p>
      {a.zeilen.length > 0 && (
        <ul className="liste-schlicht">
          {a.zeilen.map((z, i) => (
            <li
              key={i}
              className={
                "abgleich-zeile z-" + (z.zeichen === "+" ? "plus" : "achtung")
              }
            >
              <span className="abgleich-zeichen" aria-hidden="true">
                {z.zeichen}
              </span>
              <span>
                <strong>{t("abgleich.feld_" + z.feld)}</strong> {z.antrag}
                {z.vorlage && <> · {t("abgleich.vorlage", z.vorlage)}</>}
                {z.herkunft?.startsWith("wie:") && (
                  <> · {t("abgleich.wie", z.herkunft.slice(4))}</>
                )}
                {z.hinweis === "nicht_gefunden" && (
                  <> · {t("abgleich.nicht_gefunden")}</>
                )}
                <span className="unsichtbar">
                  {t(
                    z.zeichen === "+"
                      ? "abgleich.zusaetzlich"
                      : "abgleich.abweichung",
                  )}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function heute(): string {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

export function Eintritt({ mandant }: { mandant: string }) {
  const t = useT();
  const { status, fehler } = useStatus(mandant, true);
  const [ous, setOus] = useState<OU[]>([]);
  const [gruppen, setGruppen] = useState<Gruppe[]>([]);
  const [gruppenFilter, setGruppenFilter] = useState("");
  const leer = {
    ou_id: "",
    vorname: "",
    nachname: "",
    anmeldename: "",
    upn_suffix: "",
    mail: "",
    titel: "",
    abteilung: "",
    telefon: "",
    beschreibung: "",
    kennwort: "",
    wechseln: true,
    aktiv: true,
    gruppen: [] as string[],
    grund: "",
    zugang_an_person: false,
    nummer: null as number | null,
  };
  // Schlüssel der zuletzt angewendeten Vorlage. Ein Ref, kein Zustand: Als
  // Abhängigkeit des Effekts verwarf das Setzen den eigenen Ladevorgang
  // (Aufräumen setzt „aktiv“ auf false), und die Vorlage kam nie an.
  const angewendet = useRef("");
  const [f, setF] = useState(leer);
  const [loginHand, setLoginHand] = useState(false);
  const loginHandRef = useRef(false);
  loginHandRef.current = loginHand;
  const [ergebnis, setErgebnis] = useState<{
    konto: AdKonto;
    kennwort?: string;
  } | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  const schreibOUs = useMemo(() => {
    const basen = (status?.freigaben ?? [])
      .filter((x) => x.modus === "schreiben" && x.gefunden)
      .map((x) => x.dn.toLowerCase());
    return ous.filter((o) =>
      basen.some(
        (b) => o.dn.toLowerCase() === b || o.dn.toLowerCase().endsWith("," + b),
      ),
    );
  }, [ous, status]);
  useEffect(() => {
    if (!status?.verbunden || !status.anbindung) return;
    setF((x) => ({
      ...x,
      upn_suffix: x.upn_suffix || domaene(status.anbindung!.basis),
    }));
    ausfuehren(async () => {
      const [o, g] = await Promise.all([
        api<{ ous: OU[] }>("GET", `/api/v1/ad/${mandant}/ous`),
        api<{ gruppen: Gruppe[] }>("GET", `/api/v1/ad/${mandant}/gruppen`),
      ]);
      setOus(o.ous);
      setGruppen(g.gruppen);
    });
  }, [status, mandant, ausfuehren]);
  useEffect(() => {
    if (!f.ou_id && schreibOUs[0])
      setF((x) => ({ ...x, ou_id: schreibOUs[0]!.id }));
  }, [schreibOUs, f.ou_id]);
  // UPN-Endungen, die das Verzeichnis für die gewählte OU kennt, und die
  // Mail-Domänen der Anbindung: Der Server lässt nur diese zu.
  const [endungen, setEndungen] = useState<string[]>([]);
  const [mailDomaenen, setMailDomaenen] = useState<string[] | null>(null);
  useEffect(() => {
    if (!status?.verbunden || !f.ou_id) return;
    api<{ endungen: string[] }>(
      "GET",
      `/api/v1/ad/${mandant}/upn-endungen?ou_id=${f.ou_id}`,
    )
      .then((r) => setEndungen(r.endungen))
      .catch(() => setEndungen([]));
  }, [status, mandant, f.ou_id]);
  useEffect(() => {
    if (!status?.anbindung) return;
    api<{ domaenen: string[] }>("GET", `/api/v1/ad/${mandant}/mail-domaenen`)
      .then((r) => setMailDomaenen(r.domaenen))
      .catch(() => setMailDomaenen(null));
  }, [status, mandant]);
  const [vorbild, setVorbild] = useState("");
  // Vorbelegung aus einem Antrag der Vorgesetzten.
  const antragId =
    new URLSearchParams(window.location.search).get("antrag") ?? "";
  const [antrag, setAntrag] = useState<Antrag | null>(null);
  // Wirksame Vorlage der gewählten OU zum Beginn (Antrag) oder heute anwenden
  // (nicht beim Kopieren eines Kontos). Bei einem Antrag kommen die
  // Abweichungen dazu: zusätzliche Gruppen und Übernahmen („wie Kollege“).
  const [aktiveVorlage, setAktiveVorlage] = useState<WirksameVorlage | null>(
    null,
  );
  const [abgleich, setAbgleich] = useState<Abgleich | null>(null);
  useEffect(() => {
    if (new URLSearchParams(window.location.search).get("wie")) return;
    const ou = ous.find((o) => o.id === f.ou_id);
    if (!ou) return;
    const tag =
      (antrag &&
        typeof antrag.daten.beginn === "string" &&
        antrag.daten.beginn) ||
      heute();
    const key = ou.id + tag + (antrag?.id ?? "");
    if (key === angewendet.current) return;
    angewendet.current = key;
    let aktiv = true;
    let fertig = false;
    (async () => {
      const v = await api<WirksameVorlage>(
        "GET",
        `/api/v1/ad/${mandant}/vorlagen/wirksam?ou_id=${ou.id}&stichtag=${tag}`,
      );
      let extra: string[] = [];
      if (antrag) {
        const a = await api<Abgleich>(
          "GET",
          `/api/v1/antraege/${mandant}/${antrag.id}/abgleich`,
        ).catch(() => null);
        if (a) {
          setAbgleich(a);
          // Positionen nur, wenn die IT sie angenommen hat.
          extra = a.zeilen
            .filter(
              (z) =>
                z.zeichen !== "!" &&
                z.gruppe_id &&
                (z.feld !== "position" || z.entscheidung === "angenommen"),
            )
            .map((z) => z.gruppe_id!);
        }
      }
      if (!aktiv) return;
      fertig = true;
      setAktiveVorlage(v.vorhanden ? v : null);
      setF((x) => ({
        ...x,
        gruppen: [...new Set([...v.gruppen.map((g) => g.id), ...extra])],
        abteilung: x.abteilung || v.felder.abteilung?.wert || "",
        titel: x.titel || v.felder.titel?.wert || "",
        upn_suffix: v.felder.upn_suffix?.wert || x.upn_suffix,
        beschreibung: v.felder.beschreibung?.wert || x.beschreibung,
        wechseln: v.vorhanden ? v.wechseln : x.wechseln,
        aktiv: v.vorhanden ? v.aktiv : x.aktiv,
      }));
    })().catch(() => undefined);
    return () => {
      aktiv = false;
      // Abgebrochen, bevor die Vorlage ankam: beim nächsten Lauf neu laden.
      if (!fertig) angewendet.current = "";
    };
  }, [f.ou_id, ous, antrag, mandant]);
  // Anmeldename nach der Namensregel des Mandanten (frei im Verzeichnis),
  // solange er nicht von Hand geändert wurde.
  useEffect(() => {
    if (loginHand || !status?.anbindung || (!f.vorname && !f.nachname)) return;
    const h = window.setTimeout(() => {
      api<{ anmeldename: string; nummer?: number }>(
        "POST",
        `/api/v1/ad/${mandant}/anmeldename`,
        { vorname: f.vorname, nachname: f.nachname },
      )
        .then((r) =>
          setF((x) =>
            loginHandRef.current
              ? x
              : { ...x, anmeldename: r.anmeldename, nummer: r.nummer ?? null },
          ),
        )
        .catch(() => undefined);
    }, 350);
    return () => window.clearTimeout(h);
  }, [f.vorname, f.nachname, loginHand, mandant, status?.anbindung]);
  useEffect(() => {
    const wie = new URLSearchParams(window.location.search).get("wie");
    if (!wie || !ous.length || vorbild) return;
    api<{ konto: AdKonto }>("GET", `/api/v1/ad/${mandant}/konten/${wie}`)
      .then(({ konto: k }) => {
        setVorbild(k.name || k.anmeldename);
        const ou = schreibOUs.find(
          (o) => o.dn.toLowerCase() === k.ou.toLowerCase(),
        );
        const ids = gruppen
          .filter((g) =>
            (k.gruppen ?? []).some(
              (x) => x.toLowerCase() === g.dn.toLowerCase(),
            ),
          )
          .map((g) => g.id);
        setF((x) => ({
          ...x,
          ou_id: ou?.id ?? x.ou_id,
          titel: k.titel ?? "",
          abteilung: k.abteilung ?? "",
          gruppen: ids,
        }));
      })
      .catch(() => setVorbild("-"));
  }, [ous, gruppen, schreibOUs, mandant, vorbild]);
  // Vorbelegung aus einem Antrag der Vorgesetzten (Zustand siehe oben).
  useEffect(() => {
    if (!antragId || !schreibOUs.length || antrag) return;
    api<{ antrag: Antrag }>("GET", `/api/v1/antraege/${mandant}/${antragId}`)
      .then(({ antrag: a }) => {
        setAntrag(a);
        const d = a.daten as Record<string, string>;
        const ou =
          schreibOUs.find((o) => o.id === d.ou_id) ??
          schreibOUs.find(
            (o) => !!d.ou && o.dn.toLowerCase() === d.ou.toLowerCase(),
          );
        setF((x) => ({
          ...x,
          ou_id: ou?.id ?? x.ou_id,
          vorname: d.vorname ?? "",
          nachname: d.nachname ?? "",
          anmeldename: vorschlagLogin(d.vorname ?? "", d.nachname ?? ""),
          titel: d.titel || x.titel,
          abteilung: d.abteilung || x.abteilung,
          telefon: d.telefon ?? "",
          grund: t("antrag.grund_nr", a.nummer),
        }));
      })
      .catch(() => undefined);
  }, [antragId, schreibOUs, mandant, antrag, t]);
  if (fehler) return <p className="meldung fehler">{fehler}</p>;
  if (!status) return <p>{t("verw.laedt")}</p>;
  const setze = (k: keyof typeof leer, v: string | boolean) => {
    setF((x) => {
      const n = { ...x, [k]: v } as typeof leer;
      if ((k === "vorname" || k === "nachname") && !loginHand)
        n.anmeldename = vorschlagLogin(n.vorname, n.nachname);
      return n;
    });
  };
  const sichtbareGruppen = gruppen.filter(
    (g) =>
      !gruppenFilter ||
      g.name.toLowerCase().includes(gruppenFilter.toLowerCase()),
  );
  return (
    <div className="seite">
      <Einrichten status={status} t={t} />
      {status.rolle === "leser" &&
        (status.aktionen?.length ? (
          <p className="hinweis-text">
            {t(
              "rollen.status_hinweis",
              (status.eigene_rollen ?? []).join(", "),
              status.aktionen.map((x) => t("rollen.a_" + x)).join(", "),
            )}
          </p>
        ) : (
          <p className="hinweis-text">{t("ad.nur_lesen")}</p>
        ))}
      {ergebnis && (
        <section className="panel">
          <h2>{t("ad.angelegt_titel", ergebnis.konto.name)}</h2>
          {ergebnis.kennwort && (
            <Einmal
              kennwort={ergebnis.kennwort}
              t={t}
              onZu={() => setErgebnis({ ...ergebnis, kennwort: undefined })}
            />
          )}
          <div className="reihe">
            <a
              className="knopf"
              href={adresse("/konten/" + ergebnis.konto.id)}
              onClick={(e) => (
                e.preventDefault(),
                navigiere("/konten/" + ergebnis.konto.id)
              )}
            >
              {t("ad.zum_konto")}
            </a>
            <button
              type="button"
              className="knopf"
              onClick={() => (
                setErgebnis(null),
                setF({ ...leer, ou_id: f.ou_id, upn_suffix: f.upn_suffix }),
                setLoginHand(false)
              )}
            >
              {t("ad.noch_eins")}
            </button>
          </div>
        </section>
      )}
      {!ergebnis && status.anbindung && status.rolle !== "leser" && (
        <form
          className="panel formular"
          onSubmit={(e) => {
            e.preventDefault();
            ausfuehren(async () => {
              // Ein Eintritt wird erst angenommen, dann angelegt; der Server
              // schließt den Antrag mit dem Konto ab (auch unter Vier-Augen).
              const ausAntrag = antrag?.status === "angenommen";
              const r = await api<{
                konto: AdKonto;
                kennwort?: string;
                bestaetigung?: string;
              }>("POST", `/api/v1/ad/${mandant}/konten`, {
                ...f,
                antrag_id: ausAntrag ? antrag!.id : undefined,
              });
              if (r.bestaetigung) return t("sicher.wartet");
              if (antrag && ausAntrag) {
                const bis = antrag.daten.befristet_bis;
                if (typeof bis === "string" && bis)
                  await api(
                    "POST",
                    `/api/v1/ad/${mandant}/konten/${r.konto.id}/ablauf`,
                    { datum: bis, grund: f.grund },
                  ).catch(() => undefined);
                setAntrag({ ...antrag, status: "erledigt" });
              }
              setErgebnis(r);
            });
          }}
        >
          <h2>{t("ad.eintritt_titel")}</h2>
          <p className="leise">{t("ad.eintritt_text")}</p>
          {vorbild && vorbild !== "-" && (
            <p className="hinweis-text">{t("ad.wie_hinweis", vorbild)}</p>
          )}
          {antrag && (
            <p className="hinweis-text">
              {t(
                "antrag.eintritt_hinweis",
                antrag.nummer,
                antrag.eingereicht_von || antrag.von || "–",
              )}
              {typeof antrag.daten.beginn === "string" &&
                " " + t("antrag.beginn_hinweis", antrag.daten.beginn)}
              {typeof antrag.daten.bemerkung === "string" &&
                " " + antrag.daten.bemerkung}
            </p>
          )}
          {!vorbild && aktiveVorlage && (
            <p className="hinweis-text">
              {t(
                "ad.vorlage_hinweis",
                aktiveVorlage.ebenen.map(ouPfad).join(" + "),
              )}
            </p>
          )}
          {abgleich && <AbgleichListe a={abgleich} t={t} />}
          {schreibOUs.length === 0 && (
            <p className="hinweis-text">{t("ad.keine_schreib_ou")}</p>
          )}
          <label className="feld">
            <span>{t("ad.ou")}</span>
            <select
              value={f.ou_id}
              onChange={(e) => setze("ou_id", e.target.value)}
              required
            >
              {schreibOUs.map((o) => (
                <option key={o.id} value={o.id}>
                  {ouPfad(o.dn)}
                </option>
              ))}
            </select>
          </label>
          <div className="raster-2">
            <label className="feld">
              <span>{t("ad.vorname")}</span>
              <input
                value={f.vorname}
                onChange={(e) => setze("vorname", e.target.value)}
                required
                maxLength={64}
                autoComplete="off"
              />
            </label>
            <label className="feld">
              <span>{t("ad.nachname")}</span>
              <input
                value={f.nachname}
                onChange={(e) => setze("nachname", e.target.value)}
                required
                maxLength={64}
                autoComplete="off"
              />
            </label>
            <label className="feld">
              <span>{t("ad.anmeldename")}</span>
              <input
                className="mono"
                value={f.anmeldename}
                onChange={(e) => (
                  setLoginHand(true),
                  setF((x) => ({
                    ...x,
                    anmeldename: e.target.value,
                    nummer: null,
                  }))
                )}
                required
                maxLength={20}
                pattern="[A-Za-z0-9._\-]{1,20}"
                autoComplete="off"
              />
              <small className="leise">{t("ad.anmeldename_hinweis")}</small>
            </label>
            <label className="feld">
              <span>{t("ad.upn_suffix")}</span>
              {endungen.length > 0 ? (
                <select
                  value={f.upn_suffix.toLowerCase()}
                  onChange={(e) => setze("upn_suffix", e.target.value)}
                >
                  {!endungen.includes(f.upn_suffix.toLowerCase()) && (
                    <option value={f.upn_suffix.toLowerCase()}>
                      {f.upn_suffix || "–"}
                    </option>
                  )}
                  {endungen.map((x) => (
                    <option key={x} value={x}>
                      {x}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  value={f.upn_suffix}
                  onChange={(e) => setze("upn_suffix", e.target.value)}
                  maxLength={200}
                />
              )}
              <small className="leise">
                {f.upn_suffix &&
                endungen.length > 0 &&
                !endungen.includes(f.upn_suffix.toLowerCase())
                  ? t("ad.upn_unbekannt")
                  : f.anmeldename && f.upn_suffix
                    ? f.anmeldename + "@" + f.upn_suffix
                    : ""}
              </small>
            </label>
            <label className="feld">
              <span>{t("ad.mail")}</span>
              <input
                type="email"
                value={f.mail}
                onChange={(e) => setze("mail", e.target.value)}
                maxLength={200}
              />
              {mailDomaenen && (
                <small className="leise">
                  {mailDomaenen.length > 0
                    ? t(
                        "ad.mail_domaenen_erlaubt",
                        mailDomaenen.map((d) => "@" + d).join(", "),
                      )
                    : t("ad.mail_domaenen_keine")}
                </small>
              )}
            </label>
            <label className="feld">
              <span>{t("ad.telefon")}</span>
              <input
                value={f.telefon}
                onChange={(e) => setze("telefon", e.target.value)}
                maxLength={64}
              />
            </label>
            <label className="feld">
              <span>{t("ad.titel")}</span>
              <input
                value={f.titel}
                onChange={(e) => setze("titel", e.target.value)}
                maxLength={128}
              />
            </label>
            <label className="feld">
              <span>{t("ad.abteilung")}</span>
              <input
                value={f.abteilung}
                onChange={(e) => setze("abteilung", e.target.value)}
                maxLength={128}
              />
            </label>
            <label className="feld">
              <span>{t("ad.beschreibung")}</span>
              <input
                value={f.beschreibung}
                onChange={(e) => setze("beschreibung", e.target.value)}
                maxLength={256}
              />
            </label>
          </div>
          <fieldset className="gruppen-wahl">
            <legend>{t("ad.gruppen", f.gruppen.length)}</legend>
            {gruppen.length > 8 && (
              <input
                type="search"
                value={gruppenFilter}
                onChange={(e) => setGruppenFilter(e.target.value)}
                placeholder={t("ad.gruppen_filter")}
                aria-label={t("ad.gruppen_filter")}
              />
            )}
            {gruppen.length === 0 && (
              <p className="leise">{t("ad.keine_gruppen")}</p>
            )}
            <div className="haken-gruppe">
              {sichtbareGruppen.map((g) => (
                <label key={g.id} className="haken-feld" title={g.dn}>
                  <input
                    type="checkbox"
                    checked={f.gruppen.includes(g.id)}
                    onChange={(e) =>
                      setF((x) => ({
                        ...x,
                        gruppen: e.target.checked
                          ? [...x.gruppen, g.id]
                          : x.gruppen.filter((y) => y !== g.id),
                      }))
                    }
                  />
                  <span>{g.name}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <label className="feld">
            <span>{t("ad.kennwort_neu")}</span>
            <input
              className="mono"
              value={f.kennwort}
              onChange={(e) => setze("kennwort", e.target.value)}
              maxLength={128}
              autoComplete="off"
              placeholder={t("ad.kennwort_leer_vorschlag")}
            />
          </label>
          <label className="haken-feld">
            <input
              type="checkbox"
              checked={f.wechseln}
              onChange={(e) => setze("wechseln", e.target.checked)}
            />
            <span>{t("ad.wechseln")}</span>
          </label>
          <label className="haken-feld">
            <input
              type="checkbox"
              checked={f.aktiv}
              onChange={(e) => setze("aktiv", e.target.checked)}
            />
            <span>{t("ad.sofort_aktiv")}</span>
          </label>
          <label className="haken-feld">
            <input
              type="checkbox"
              checked={f.zugang_an_person}
              onChange={(e) => setze("zugang_an_person", e.target.checked)}
            />
            <span>{t("mail.zugang_an_person")}</span>
          </label>
          <label className="feld">
            <span>{t("ad.grund")}</span>
            <input
              value={f.grund}
              onChange={(e) => setze("grund", e.target.value)}
              maxLength={300}
              placeholder={t("ad.grund_platzhalter")}
            />
          </label>
          {anzeige}
          <div className="reihe">
            <button className="knopf voll" disabled={!schreibOUs.length}>
              {t("ad.anlegen")}
            </button>
          </div>
        </form>
      )}
      {!ergebnis && anzeige && status.rolle === "leser" && anzeige}
    </div>
  );
}

// --- Organisation -----------------------------------------------------------

export function Organisation({ mandant }: { mandant: string }) {
  const t = useT();
  const { status, fehler } = useStatus(mandant, true);
  const [ous, setOus] = useState<OU[] | null>(null);
  const [stichtag, setStichtag] = useState(heute());
  const [gewaehlt, setGewaehlt] = useState<OU | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  useEffect(() => {
    if (!status?.verbunden || !status.anbindung) return;
    ausfuehren(async () =>
      setOus(
        (await api<{ ous: OU[] }>("GET", `/api/v1/ad/${mandant}/ous`)).ous,
      ),
    );
  }, [status, mandant, ausfuehren]);
  if (fehler) return <p className="meldung fehler">{fehler}</p>;
  if (!status) return <p>{t("verw.laedt")}</p>;
  return (
    <div className="seite">
      <Einrichten status={status} t={t} />
      {anzeige}
      {ous && status.anbindung && (
        <section className="panel">
          <h2>{t("ad.org_titel")}</h2>
          <p className="leise">{t("ad.org_text")}</p>
          <label className="feld schmal-feld">
            <span>{t("struktur.stichtag")}</span>
            <input
              type="date"
              value={stichtag}
              onChange={(e) => setStichtag(e.target.value || heute())}
            />
          </label>
          <div className="org-raster">
            <OUBaum
              ous={ous}
              basis={status.anbindung.basis}
              freigaben={status.freigaben}
              t={t}
              aktion={(o) =>
                status.freigaben.some(
                  (f) =>
                    o.dn.toLowerCase() === f.dn.toLowerCase() ||
                    o.dn.toLowerCase().endsWith("," + f.dn.toLowerCase()),
                ) ? (
                  <button
                    type="button"
                    className="klein"
                    aria-pressed={gewaehlt?.id === o.id}
                    onClick={() =>
                      setGewaehlt(gewaehlt?.id === o.id ? null : o)
                    }
                  >
                    {t("struktur.ansehen")}
                  </button>
                ) : null
              }
            />
            {gewaehlt && (
              <OUDetail
                key={gewaehlt.id + stichtag}
                mandant={mandant}
                ou={gewaehlt}
                stichtag={stichtag}
                admin={status.rolle === "admin"}
                schreiben={status.freigaben.some(
                  (f) =>
                    f.modus === "schreiben" &&
                    (gewaehlt.dn.toLowerCase() === f.dn.toLowerCase() ||
                      gewaehlt.dn
                        .toLowerCase()
                        .endsWith("," + f.dn.toLowerCase())),
                )}
              />
            )}
          </div>
        </section>
      )}
    </div>
  );
}

function OUBaum({
  ous,
  basis,
  freigaben,
  t,
  aktion,
}: {
  ous: OU[];
  basis: string;
  freigaben: Freigabe[];
  t: T;
  aktion?: (o: OU) => ReactNode;
}) {
  const sortiert = [...ous].sort((a, b) =>
    ouPfad(a.dn).localeCompare(ouPfad(b.dn)),
  );
  const tiefe = (dn: string) => Math.max(0, ouPfad(dn).split(" › ").length - 1);
  const freigabe = (dn: string) => {
    const l = dn.toLowerCase();
    let best: Freigabe | undefined;
    for (const f of freigaben) {
      const b = f.dn.toLowerCase();
      if (
        (l === b || l.endsWith("," + b)) &&
        (!best || b.length > best.dn.length)
      )
        best = f;
    }
    return best;
  };
  return (
    <ul className="ou-baum" aria-label={basis}>
      {sortiert.map((o) => {
        const fr = freigabe(o.dn);
        const direkt = fr && fr.dn.toLowerCase() === o.dn.toLowerCase();
        return (
          <li
            key={o.id}
            style={{ paddingInlineStart: tiefe(o.dn) * 20 + "px" }}
          >
            <span className="ou-name">
              {o.name}
              {o.art === "container" && (
                <small className="leise"> · {t("ad.container")}</small>
              )}
            </span>
            {fr && (
              <span
                className={
                  "plakette " +
                  (fr.modus === "schreiben" ? "schreiben" : "lesen")
                }
              >
                {fr.modus === "schreiben"
                  ? t("ad.modus_schreiben")
                  : t("ad.modus_lesen")}
                {!direkt && " · " + t("ad.geerbt")}
              </span>
            )}
            {aktion?.(o)}
          </li>
        );
      })}
    </ul>
  );
}

// --- Einstellungen: Anbindung, Freigaben, Rechteprüfung --------------------

interface Verz {
  id: string;
  name: string;
  art: string;
  url: string;
  mandant: string;
}

export function AdEinstellungen({ mandant }: { mandant: string }) {
  const t = useT();
  const { status, laden } = useStatus(mandant, true);
  const [verz, setVerz] = useState<Verz[]>([]);
  const [ous, setOus] = useState<OU[] | null>(null);
  const [bericht, setBericht] = useState<Bericht | null>(null);
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  useEffect(() => {
    api<{ verzeichnisse: Verz[] }>(
      "GET",
      `/api/v1/verzeichnisse?mandant=${mandant}`,
    )
      .then((r) =>
        setVerz(
          r.verzeichnisse.filter(
            (v) => v.art === "ldap" && v.mandant === mandant,
          ),
        ),
      )
      .catch(() => setVerz([]));
  }, [mandant]);
  useEffect(() => {
    if (!status?.verbunden || !status.anbindung) return;
    api<{ ous: OU[] }>("GET", `/api/v1/ad/${mandant}/ous`)
      .then((r) => setOus(r.ous))
      .catch(() => setOus(null));
    api<Bericht>("GET", `/api/v1/ad/${mandant}/rechte`)
      .then(setBericht)
      .catch(() => setBericht(null));
  }, [status, mandant]);
  if (!status) return <p>{t("verw.laedt")}</p>;
  // Zum Ändern freigeben: erst zeigen, was in der OU liegt und geschützt
  // bleibt; bei CN=Users und CN=Builtin die Warnung, die zu bestätigen ist.
  const zumAendern = (
    ouId: string,
    dn: string,
    weiter: (bestaetigt: boolean) => Promise<void>,
  ) =>
    ausfuehren(async () => {
      const v = await api<{
        besonders?: string;
        konten: number;
        gruppen: number;
        mehr: boolean;
      }>("GET", `/api/v1/ad/${mandant}/freigaben/vorschau?ou_id=${ouId}`);
      fragen(
        <>
          <p>
            <strong>{t("ad.freigabe_frage", ouPfad(dn))}</strong>
          </p>
          <p>
            {t("ad.freigabe_inhalt", v.konten, v.gruppen)}
            {v.mehr && " " + t("ad.freigabe_inhalt_mehr")}
          </p>
          {v.besonders && (
            <p className="meldung warnung" role="alert">
              <span className="zst ad-warn umbrechen kopfbuendig">
                <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
                  <path d="M6 1l5 10H1z" />
                </svg>
                <span>
                  <strong>{t("ad.freigabe_warnung")}</strong>{" "}
                  {t("ad.freigabe_warnung_" + v.besonders)}
                </span>
              </span>
            </p>
          )}
        </>,
        v.besonders ? t("ad.freigabe_trotzdem") : t("ad.freigeben_schreiben"),
        () =>
          void ausfuehren(() => weiter(!!v.besonders), t("konto.gespeichert")),
      );
    });
  const freigeben = (o: OU, modus: string) => {
    const anlegen = async (bestaetigt: boolean) => {
      await api("POST", `/api/v1/ad/${mandant}/freigaben`, {
        ou_id: o.id,
        modus,
        bestaetigt,
      });
      await laden();
    };
    return modus === "schreiben"
      ? zumAendern(o.id, o.dn, anlegen)
      : ausfuehren(() => anlegen(false), t("konto.gespeichert"));
  };
  const direkt = (o: OU) => status.freigaben.find((f) => f.ou_id === o.id);
  return (
    <div className="stapel">
      <section className="panel">
        <h2>{t("ad.anbindung_titel")}</h2>
        <p className="leise">{t("ad.anbindung_text")}</p>
        {verz.length === 0 ? (
          <p className="hinweis-text">
            {t("ad.anbindung_keine")}{" "}
            <a
              href={adresse("/verwaltung/verzeichnisse")}
              onClick={(e) => (
                e.preventDefault(),
                navigiere("/verwaltung/verzeichnisse")
              )}
            >
              {t("verw.reiter_verzeichnisse")}
            </a>
          </p>
        ) : (
          <label className="feld">
            <span>{t("ad.anbindung_wahl")}</span>
            <select
              value={status.anbindung?.id ?? ""}
              onChange={(e) =>
                ausfuehren(async () => {
                  await api("PUT", `/api/v1/ad/${mandant}/anbindung`, {
                    verzeichnis_id: e.target.value,
                  });
                  await laden();
                }, t("konto.gespeichert"))
              }
            >
              <option value="">{t("ad.anbindung_aus")}</option>
              {verz.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.name} ({v.url})
                </option>
              ))}
            </select>
          </label>
        )}
        {status.anbindung && (
          <dl className="dl">
            <div className="dl-paar">
              <dt>{t("ad.dienstkonto")}</dt>
              <dd className="mono">{status.anbindung.dienstkonto}</dd>
            </div>
            <div className="dl-paar">
              <dt>{t("ad.basis")}</dt>
              <dd className="mono">{status.anbindung.basis}</dd>
            </div>
            <div className="dl-paar">
              <dt>{t("ad.verbindung")}</dt>
              <dd>
                {status.verbunden
                  ? t("ad.verbunden")
                  : status.fehler || t("ad.nicht_verbunden")}
              </dd>
            </div>
          </dl>
        )}
        {anzeige}
      </section>

      {status.anbindung && (
        <section className="panel">
          <h2>{t("ad.freigaben")}</h2>
          <p className="leise">{t("ad.freigaben_text")}</p>
          {status.freigaben
            .filter((f) => f.warnung && f.modus === "schreiben")
            .map((f) => (
              <p className="meldung warnung" key={f.id}>
                <span className="zst ad-warn umbrechen kopfbuendig">
                  <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
                    <path d="M6 1l5 10H1z" />
                  </svg>
                  <span>
                    <strong>
                      {t("ad.freigabe_warnung_bestehend", ouPfad(f.dn))}
                    </strong>{" "}
                    {t("ad.freigabe_warnung_" + f.warnung)}
                  </span>
                </span>
              </p>
            ))}
          {status.freigaben.length > 0 && (
            <div className="tabelle-rahmen">
              <table className="daten">
                <thead>
                  <tr>
                    <th>{t("ad.ou")}</th>
                    <th>{t("ad.modus")}</th>
                    <th>{t("verw.aktionen")}</th>
                  </tr>
                </thead>
                <tbody>
                  {status.freigaben.map((f) => (
                    <tr key={f.id}>
                      <td>
                        {ouPfad(f.dn)}
                        {!f.gefunden && (
                          <span className="marke-art">{t("ad.ou_fehlt")}</span>
                        )}
                        {f.warnung && f.modus === "schreiben" && (
                          <span className="hinweis-zeile">
                            <span className="zst ad-warn">
                              <svg
                                aria-hidden="true"
                                focusable="false"
                                viewBox="0 0 12 12"
                              >
                                <path d="M6 1l5 10H1z" />
                              </svg>
                              {t("ad.freigabe_markiert")}
                            </span>
                          </span>
                        )}
                      </td>
                      <td>
                        <select
                          aria-label={t("ad.modus")}
                          value={f.modus}
                          onChange={(e) => {
                            const modus = e.target.value;
                            const aendern = async (bestaetigt: boolean) => {
                              await api(
                                "PATCH",
                                `/api/v1/ad/${mandant}/freigaben/${f.id}`,
                                { modus, bestaetigt },
                              );
                              await laden();
                            };
                            if (modus === "schreiben")
                              void zumAendern(f.ou_id, f.dn, aendern);
                            else
                              void ausfuehren(
                                () => aendern(false),
                                t("konto.gespeichert"),
                              );
                          }}
                        >
                          <option value="lesen">{t("ad.modus_lesen")}</option>
                          <option value="schreiben">
                            {t("ad.modus_schreiben")}
                          </option>
                        </select>
                      </td>
                      <td>
                        <button
                          className="klein"
                          onClick={() =>
                            fragen(
                              t("ad.frage_freigabe_weg", ouPfad(f.dn)),
                              t("ad.entfernen"),
                              () =>
                                ausfuehren(async () => {
                                  await api(
                                    "DELETE",
                                    `/api/v1/ad/${mandant}/freigaben/${f.id}`,
                                  );
                                  await laden();
                                }),
                            )
                          }
                        >
                          {t("ad.entfernen")}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {ous && (
            <>
              <h3>{t("ad.ou_waehlen")}</h3>
              <OUBaum
                ous={ous}
                basis={status.anbindung.basis}
                freigaben={status.freigaben}
                t={t}
                aktion={(o) =>
                  !direkt(o) && (
                    <span className="reihe klein-reihe">
                      <button
                        className="klein"
                        onClick={() => freigeben(o, "lesen")}
                      >
                        {t("ad.freigeben_lesen")}
                      </button>
                      <button
                        className="klein"
                        onClick={() => freigeben(o, "schreiben")}
                      >
                        {t("ad.freigeben_schreiben")}
                      </button>
                    </span>
                  )
                }
              />
            </>
          )}
        </section>
      )}

      {status.anbindung && status.rolle !== "leser" && (
        <SchutzEinstellungen mandant={mandant} />
      )}
      {status.anbindung && status.rolle !== "leser" && (
        <MailDomaenen mandant={mandant} verbunden={!!status.verbunden} />
      )}
      {status.anbindung && status.rolle === "admin" && (
        <RollenUndGruppen
          mandant={mandant}
          freigaben={status.freigaben}
          verbunden={!!status.verbunden}
        />
      )}

      {status.anbindung && ous && (
        <Vorlagen mandant={mandant} ous={ous} freigaben={status.freigaben} />
      )}
      {status.anbindung && <Namensregel mandant={mandant} />}
      {status.anbindung && <SicherheitEinstellungen mandant={mandant} />}
      {status.anbindung && status.rolle !== "leser" && (
        <DienstleisterVerwaltung
          mandant={mandant}
          admin={status.rolle === "admin"}
        />
      )}
      {status.anbindung && status.rolle === "admin" && (
        <AnbindungenVerwaltung mandant={mandant} />
      )}

      {bericht && (
        <section className="panel">
          <h2>{t("ad.rechte_titel")}</h2>
          <p className="leise">{t("ad.rechte_text", bericht.dienstkonto)}</p>
          {bericht.schreiben_gesperrt && (
            <p className="meldung fehler" role="alert">
              {t("ad.schreiben_gesperrt")}
            </p>
          )}
          <ul className="pruef-liste">
            {bericht.punkte.map((p, i) => (
              <li key={i} className={"pruef-" + p.zustand}>
                <span className="zst">
                  <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
                    {p.zustand === "ok" && <circle cx="6" cy="6" r="5" />}
                    {p.zustand === "fehlt" && <path d="M6 1l5 10H1z" />}
                    {p.zustand === "zuviel" && (
                      <path d="M3.5 1h5L11 3.5v5L8.5 11h-5L1 8.5v-5z" />
                    )}
                    {p.zustand === "ungeprueft" && (
                      <rect
                        x="1.5"
                        y="1.5"
                        width="9"
                        height="9"
                        fill="none"
                        strokeDasharray="2 1.5"
                        strokeWidth="1.4"
                      />
                    )}
                  </svg>
                  {t("ad.pruef_" + p.zustand)}
                </span>
                <span>
                  <strong>{p.titel}</strong>
                  <small className="leise">
                    {" "}
                    ·{" "}
                    {p.bereich === "Domäne"
                      ? t("ad.domaene")
                      : ouPfad(p.bereich) || p.bereich}
                  </small>
                  {p.hinweis && (
                    <span className="hinweis-zeile">{p.hinweis}</span>
                  )}
                </span>
              </li>
            ))}
          </ul>
          <details>
            <summary>{t("ad.rechte_anleitung_titel")}</summary>
            <p>{t("ad.rechte_anleitung")}</p>
            <pre className="mono anleitung">{t("ad.rechte_befehle")}</pre>
          </details>
        </section>
      )}
      {element}
    </div>
  );
}

function Vorlagen({
  mandant,
  ous,
  freigaben,
}: {
  mandant: string;
  ous: OU[];
  freigaben: Freigabe[];
}) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [vorlagen, setVorlagen] = useState<Vorlage[]>([]);
  const [gruppen, setGruppen] = useState<Gruppe[]>([]);
  const leer = {
    ou_id: "",
    gruppen: [] as string[],
    gruppen_ohne: [] as string[],
    abteilung: "",
    titel: "",
    upn_suffix: "",
    beschreibung: "",
    wechseln: true,
    aktiv: true,
    gueltig_ab: "",
  };
  const [f, setF] = useState(leer);
  const laden = useCallback(async () => {
    const [v, g] = await Promise.all([
      api<{ vorlagen: Vorlage[] }>("GET", `/api/v1/ad/${mandant}/vorlagen`),
      api<{ gruppen: Gruppe[] }>("GET", `/api/v1/ad/${mandant}/gruppen`),
    ]);
    setVorlagen(v.vorlagen);
    setGruppen(g.gruppen);
  }, [mandant]);
  useEffect(() => {
    ausfuehren(laden);
  }, [laden, ausfuehren]);
  const schreib = freigaben
    .filter((x) => x.modus === "schreiben" && x.gefunden)
    .map((x) => x.dn.toLowerCase());
  const wahl = ous.filter((o) =>
    schreib.some(
      (b) => o.dn.toLowerCase() === b || o.dn.toLowerCase().endsWith("," + b),
    ),
  );
  const bearbeite = (v: Vorlage) =>
    setF({
      ou_id: v.ou_id,
      gruppen: v.gruppen.map((g) => g.id),
      gruppen_ohne: v.gruppen_ohne.map((g) => g.id),
      abteilung: v.abteilung,
      titel: v.titel,
      upn_suffix: v.upn_suffix,
      beschreibung: v.beschreibung,
      wechseln: v.wechseln,
      aktiv: v.aktiv,
      gueltig_ab: v.gueltig_ab === "1970-01-01" ? "" : v.gueltig_ab,
    });
  return (
    <section className="panel">
      <h2>{t("ad.vorlagen_titel")}</h2>
      <p className="leise">{t("ad.vorlagen_text")}</p>
      {vorlagen.length > 0 && (
        <div className="tabelle-rahmen">
          <table className="daten">
            <thead>
              <tr>
                <th>{t("ad.ou")}</th>
                <th>{t("ad.gueltig_ab")}</th>
                <th>{t("ad.gruppen_kopf")}</th>
                <th>{t("ad.vorgaben")}</th>
                <th>{t("verw.aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {vorlagen.map((v) => (
                <tr key={v.id}>
                  <td>
                    {ouPfad(v.dn)}
                    {!v.gefunden && (
                      <span className="marke-art">{t("ad.ou_fehlt")}</span>
                    )}
                  </td>
                  <td>
                    {v.gueltig_ab === "1970-01-01"
                      ? t("ad.immer")
                      : v.gueltig_ab}
                  </td>
                  <td>
                    {v.gruppen.map((g) => g.name).join(", ") || "–"}
                    {v.gruppen_ohne.length > 0 && (
                      <small className="block leise">
                        {t(
                          "ad.ohne_geerbt",
                          v.gruppen_ohne.map((g) => g.name).join(", "),
                        )}
                      </small>
                    )}
                  </td>
                  <td>
                    {[
                      v.titel,
                      v.abteilung,
                      v.upn_suffix && "@" + v.upn_suffix,
                      v.aktiv ? t("ad.sofort_aktiv") : "",
                    ]
                      .filter(Boolean)
                      .join(" · ") || "–"}
                    {v.upn_unzulaessig && (
                      <span className="hinweis-zeile">
                        <span className="zst ad-warn umbrechen kopfbuendig">
                          <svg
                            aria-hidden="true"
                            focusable="false"
                            viewBox="0 0 12 12"
                          >
                            <path d="M6 1l5 10H1z" />
                          </svg>
                          <span>
                            {t("ad.vorlage_upn_unzulaessig", v.upn_suffix)}
                          </span>
                        </span>
                      </span>
                    )}
                  </td>
                  <td>
                    <div className="reihe">
                      <button className="klein" onClick={() => bearbeite(v)}>
                        {t("ad.bearbeiten_kurz")}
                      </button>
                      <button
                        className="klein"
                        onClick={() =>
                          fragen(
                            t("ad.frage_vorlage_weg", ouPfad(v.dn)),
                            t("ad.entfernen"),
                            () =>
                              ausfuehren(async () => {
                                await api(
                                  "DELETE",
                                  `/api/v1/ad/${mandant}/vorlagen/${v.id}`,
                                );
                                await laden();
                              }),
                          )
                        }
                      >
                        {t("ad.entfernen")}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {wahl.length === 0 ? (
        <p className="hinweis-text">{t("ad.keine_schreib_ou")}</p>
      ) : (
        <form
          className="unterpanel formular"
          onSubmit={(e) => {
            e.preventDefault();
            ausfuehren(async () => {
              await api("PUT", `/api/v1/ad/${mandant}/vorlagen`, f);
              setF(leer);
              await laden();
            }, t("konto.gespeichert"));
          }}
        >
          <h3>{t("ad.vorlage_neu")}</h3>
          <label className="feld">
            <span>{t("ad.ou")}</span>
            <select
              value={f.ou_id}
              onChange={(e) => setF({ ...f, ou_id: e.target.value })}
              required
            >
              <option value="">{t("ad.ou_waehlen_kurz")}</option>
              {wahl.map((o) => (
                <option key={o.id} value={o.id}>
                  {ouPfad(o.dn)}
                </option>
              ))}
            </select>
          </label>
          <label className="feld">
            <span>{t("ad.gueltig_ab")}</span>
            <input
              type="date"
              value={f.gueltig_ab}
              onChange={(e) => setF({ ...f, gueltig_ab: e.target.value })}
            />
            <small className="leise">{t("ad.gueltig_ab_hinweis")}</small>
          </label>
          <div className="raster-2">
            {(
              ["titel", "abteilung", "upn_suffix", "beschreibung"] as const
            ).map((k) => (
              <label className="feld" key={k}>
                <span>{t("ad." + k)}</span>
                <input
                  value={f[k]}
                  maxLength={k === "beschreibung" ? 256 : 128}
                  onChange={(e) => setF({ ...f, [k]: e.target.value })}
                />
              </label>
            ))}
          </div>
          <fieldset className="gruppen-wahl">
            <legend>{t("ad.gruppen", f.gruppen.length)}</legend>
            {gruppen.length === 0 && (
              <p className="leise">{t("ad.keine_gruppen")}</p>
            )}
            <div className="haken-gruppe">
              {gruppen.map((g) => (
                <label key={g.id} className="haken-feld" title={g.dn}>
                  <input
                    type="checkbox"
                    checked={f.gruppen.includes(g.id)}
                    onChange={(e) =>
                      setF({
                        ...f,
                        gruppen: e.target.checked
                          ? [...f.gruppen, g.id]
                          : f.gruppen.filter((x) => x !== g.id),
                      })
                    }
                  />
                  <span>{g.name}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset className="gruppen-wahl">
            <legend>{t("ad.gruppen_ohne", f.gruppen_ohne.length)}</legend>
            <p className="leise">{t("ad.gruppen_ohne_text")}</p>
            <div className="haken-gruppe">
              {gruppen.map((g) => (
                <label key={g.id} className="haken-feld" title={g.dn}>
                  <input
                    type="checkbox"
                    checked={f.gruppen_ohne.includes(g.id)}
                    onChange={(e) =>
                      setF({
                        ...f,
                        gruppen_ohne: e.target.checked
                          ? [...f.gruppen_ohne, g.id]
                          : f.gruppen_ohne.filter((x) => x !== g.id),
                      })
                    }
                  />
                  <span>{g.name}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <label className="haken-feld">
            <input
              type="checkbox"
              checked={f.wechseln}
              onChange={(e) => setF({ ...f, wechseln: e.target.checked })}
            />
            <span>{t("ad.wechseln")}</span>
          </label>
          <label className="haken-feld">
            <input
              type="checkbox"
              checked={f.aktiv}
              onChange={(e) => setF({ ...f, aktiv: e.target.checked })}
            />
            <span>{t("ad.sofort_aktiv")}</span>
          </label>
          {anzeige}
          <div className="reihe">
            <button className="knopf voll">{t("verw.speichern")}</button>
          </div>
        </form>
      )}
      {element}
    </section>
  );
}
