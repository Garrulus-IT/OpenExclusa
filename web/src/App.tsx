// SPDX-License-Identifier: AGPL-3.0-only

// Rahmen der Oberfläche nach dem Design-Entwurf: Seitenleiste in Nachtblau
// mit Zeichen, Mandantenwahl und Menü, oben Titel und Knöpfe, darunter der
// Inhalt. Unter 1020 px klappt die Seitenleiste ein und öffnet sich über den
// Knopf „Menü“.

import { GruppenSeite } from "./Gruppen";
import { ZeichenKlein, Wortmarke } from "./Zeichen";
import {
  logoAdresse,
  MARKE_EREIGNIS,
  MarkeKontext,
  useMarke,
  useMarkeLaden,
} from "./markeLaufzeit";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  ApiError,
  setCsrf,
  setSprache,
  type Ich,
  type MandantWahl,
} from "./api";
import { Anmeldung } from "./Anmeldung";
import { Einrichtung } from "./Einrichtung";
import { Konto } from "./Konto";
import { Verwaltung } from "./Verwaltung";
import { Eintritt, Heute, KontenSeite, Organisation } from "./Verzeichnis";
import { Antraege } from "./Antraege";
import { Mitteilungen } from "./Mitteilungen";
import { Vorgang } from "./Vorgang";
import { ProtokollSeite } from "./Protokolle";
import { ladeTexte, TexteKontext, useT, useTexte, type Texte } from "./texte";
import { aktuellesThema, wechsleThema } from "./thema";
import { adresse, innerhalb, sicheresZiel } from "./basis";

// Nach der Anmeldung zurück dorthin, wo man herkam, aber nur auf eigene Pfade.
function weiterZiel(): string {
  return sicheresZiel(
    new URLSearchParams(window.location.search).get("weiter"),
  );
}

// Mandant aus der Adresse (Link aus einer Mail: ?mandant=…), sonst der gemerkte.
function mandantAusAdresse(): string {
  const m = new URLSearchParams(window.location.search).get("mandant") ?? "";
  return /^[0-9a-f-]{36}$/i.test(m) ? m : "";
}

export function navigiere(pfad: string) {
  window.history.pushState(null, "", adresse(pfad));
  window.dispatchEvent(new PopStateEvent("popstate"));
}

// Menüpunkte der Bereiche.
const BEREICHE = [
  { pfad: "/konten", symbol: "s-konten", text: "rahmen.konten" },
  { pfad: "/gruppen", symbol: "s-gruppen", text: "rahmen.gruppen" },
  { pfad: "/eintritt", symbol: "s-eintritt", text: "rahmen.eintritt" },
  {
    pfad: "/organisation",
    symbol: "s-organisation",
    text: "rahmen.organisation",
  },
  {
    pfad: "/mitteilungen",
    symbol: "s-mitteilung",
    text: "rahmen.mitteilungen",
  },
  { pfad: "/antraege", symbol: "s-antraege", text: "rahmen.antraege" },
  { pfad: "/protokolle", symbol: "s-protokolle", text: "rahmen.protokolle" },
] as const;

// Antragsteller sehen nur ihre Anträge, HR Mitteilungen und
// Anträge (wenn es selbst eine Einheit leitet), Leser keine Mitteilungen.
function bereicheFuer(rolle: string | undefined) {
  if (rolle === "antrag") return BEREICHE.filter((b) => b.pfad === "/antraege");
  if (rolle === "personal")
    return BEREICHE.filter(
      (b) => b.pfad === "/mitteilungen" || b.pfad === "/antraege",
    );
  if (rolle === "leser")
    return BEREICHE.filter((b) => b.pfad !== "/mitteilungen");
  return BEREICHE;
}

// Rollen ohne Zugriff aufs Verzeichnis (keine Übersicht, keine Suche).
function ohneVerzeichnis(rolle: string | undefined) {
  return rolle === "antrag" || rolle === "personal";
}

function Symbole() {
  return (
    <svg className="symbole" aria-hidden="true" focusable="false">
      <defs>
        <symbol id="s-uebersicht" viewBox="0 0 24 24">
          <path d="M4 5h7v6H4zM13 5h7v4h-7zM13 11h7v8h-7zM4 13h7v6H4z" />
        </symbol>
        <symbol id="s-konten" viewBox="0 0 24 24">
          <circle cx="9" cy="8" r="3.5" />
          <path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 4a3.5 3.5 0 0 1 0 7M21 20c0-2.6-1.6-4.8-4-5.6" />
        </symbol>
        <symbol id="s-gruppen" viewBox="0 0 24 24">
          <circle cx="8" cy="8" r="3" />
          <circle cx="16" cy="8" r="3" />
          <path d="M2 19c0-3 2.7-5 6-5 1.5 0 2.9.4 4 1.1M22 19c0-3-2.7-5-6-5s-6 2-6 5" />
        </symbol>
        <symbol id="s-eintritt" viewBox="0 0 24 24">
          <circle cx="10" cy="8" r="3.5" />
          <path d="M3 20c0-3.3 2.7-6 6-6h2M18 13v8M14 17h8" />
        </symbol>
        <symbol id="s-organisation" viewBox="0 0 24 24">
          <rect x="9" y="3" width="6" height="5" rx="1" />
          <rect x="3" y="16" width="6" height="5" rx="1" />
          <rect x="15" y="16" width="6" height="5" rx="1" />
          <path d="M12 8v4M6 16v-4h12v4" />
        </symbol>
        <symbol id="s-mitteilung" viewBox="0 0 24 24">
          <path d="M3 6h18v12H3z" />
          <path d="M3 7l9 6 9-6M15 3v3M9 3v3" />
        </symbol>
        <symbol id="s-antraege" viewBox="0 0 24 24">
          <path d="M6 3h9l4 4v14H6z" />
          <path d="M14 3v5h5M9 12h7M9 16h5" />
        </symbol>
        <symbol id="s-protokolle" viewBox="0 0 24 24">
          <path d="M7 3h10v18H7z" />
          <path d="M10 8h4M10 12h4M10 16h2M4 6v15h10" />
        </symbol>
        <symbol id="s-verwaltung" viewBox="0 0 24 24">
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9 7 7M17 17l2.1 2.1M4.9 19.1 7 17M17 7l2.1-2.1" />
        </symbol>
        <symbol id="s-konto" viewBox="0 0 24 24">
          <circle cx="12" cy="8" r="4" />
          <path d="M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1" />
        </symbol>
        <symbol id="s-sonne" viewBox="0 0 24 24">
          <circle cx="12" cy="12" r="4" />
          <path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2" />
        </symbol>
        <symbol id="s-mond" viewBox="0 0 24 24">
          <path d="M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5z" />
        </symbol>
        <symbol id="s-tuer" viewBox="0 0 24 24">
          <path d="M14 4H5v16h9M10 12h11M17 8l4 4-4 4" />
        </symbol>
        <symbol id="s-menue" viewBox="0 0 24 24">
          <path d="M4 6h16M4 12h16M4 18h16" />
        </symbol>
        <symbol id="s-zu" viewBox="0 0 24 24">
          <path d="M6 6l12 12M18 6 6 18" />
        </symbol>
        <symbol id="s-suche" viewBox="0 0 24 24">
          <circle cx="11" cy="11" r="6" />
          <path d="M16 16l4 4" />
        </symbol>
      </defs>
    </svg>
  );
}

function Symbol({ id }: { id: string }) {
  return (
    <svg className="sym" aria-hidden="true" focusable="false">
      <use href={"#" + id} />
    </svg>
  );
}

function kuerzel(name: string): string {
  const teile = name.split(/[\s.@_-]+/).filter(Boolean);
  return ((teile[0]?.[0] ?? "") + (teile[1]?.[0] ?? "")).toUpperCase() || "?";
}

function titelFuer(pfad: string, t: ReturnType<typeof useT>): string {
  if (pfad.startsWith("/verwaltung")) return t("rahmen.verwaltung");
  if (pfad.startsWith("/ueber")) return t("ueber.titel");
  if (pfad.startsWith("/konto")) return t("rahmen.konto");
  const b = BEREICHE.find((x) => pfad.startsWith(x.pfad));
  return b ? t(b.text) : t("rahmen.uebersicht");
}

function Rahmen({
  ich,
  pfad,
  mandant,
  onMandant,
  children,
  onAbmelden,
}: {
  ich: Ich;
  pfad: string;
  mandant: MandantWahl | undefined;
  onMandant: (id: string) => void;
  children: ReactNode;
  onAbmelden: () => void;
}) {
  const t = useT();
  const texte = useTexte();
  const [offen, setOffen] = useState(false);
  const [thema, setThema] = useState(aktuellesThema());
  const leiste = useRef<HTMLElement>(null);
  const marke = useMarke();
  const name =
    marke.name || texte.benennungen["text.produkt_name"]?.one || "OpenExclusa";

  // Eingeklappte Leiste: Escape schließt, der Fokus geht in die Leiste.
  useEffect(() => {
    if (!offen) return;
    leiste.current?.querySelector<HTMLElement>("select, a, button")?.focus();
    const zu = (e: KeyboardEvent) => e.key === "Escape" && setOffen(false);
    window.addEventListener("keydown", zu);
    return () => window.removeEventListener("keydown", zu);
  }, [offen]);

  const punkt = (
    href: string,
    symbol: string,
    label: string,
    aktiv: boolean,
  ) => (
    <a
      className="nav"
      href={adresse(href)}
      aria-current={aktiv ? "page" : undefined}
      onClick={(e) => {
        e.preventDefault();
        setOffen(false);
        navigiere(href);
      }}
    >
      <Symbol id={symbol} />
      <span>{label}</span>
    </a>
  );
  const rolle = mandant?.rolle
    ? t("konten.rolle_" + mandant.rolle)
    : t("rahmen.ohne_rolle");
  return (
    <>
      <Symbole />
      <a className="sprung" href="#inhalt">
        {t("rahmen.inhalt_springen")}
      </a>
      <div className={"app" + (offen ? " leiste-offen" : "")}>
        <nav
          className="leiste"
          id="leiste"
          aria-label={t("rahmen.hauptmenue")}
          ref={leiste}
        >
          <div className="kopf">
            <a
              className="marke-link"
              href={adresse("/")}
              onClick={(e) => (
                e.preventDefault(),
                setOffen(false),
                navigiere("/")
              )}
            >
              {marke.logo.hell ? (
                <span className="logo-platte">
                  <img src={logoAdresse(marke, false)} alt="" />
                </span>
              ) : (
                <ZeichenKlein />
              )}
              <Wortmarke name={name} />
            </a>
            <button
              type="button"
              className="nur-schmal knopf-nacht"
              onClick={() => setOffen(false)}
              aria-label={t("rahmen.menue_schliessen")}
            >
              <Symbol id="s-zu" />
            </button>
          </div>
          {ich.mandanten.length > 0 && (
            <label className="wahl">
              <span className="punkt" aria-hidden="true">
                {kuerzel(mandant?.name ?? "")}
              </span>
              <span className="wahl-text">
                <span className="klein">{t("rahmen.mandant")}</span>
                <select
                  value={mandant?.id ?? ""}
                  onChange={(e) => onMandant(e.target.value)}
                >
                  {ich.mandanten.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </span>
            </label>
          )}
          {!ohneVerzeichnis(mandant?.rolle) &&
            punkt("/", "s-uebersicht", t("rahmen.uebersicht"), pfad === "/")}
          {bereicheFuer(mandant?.rolle).map((b) => (
            <span key={b.pfad} className="nav-rahmen">
              {punkt(b.pfad, b.symbol, t(b.text), pfad.startsWith(b.pfad))}
            </span>
          ))}
          <div className="unten">
            {(ich.admin || ich.betreiber) &&
              punkt(
                "/verwaltung",
                "s-verwaltung",
                t("rahmen.verwaltung"),
                pfad.startsWith("/verwaltung"),
              )}
            {punkt(
              "/konto",
              "s-konto",
              t("rahmen.konto"),
              pfad.startsWith("/konto"),
            )}
            <button
              type="button"
              className="nav"
              onClick={() => setThema(wechsleThema())}
            >
              <Symbol id={thema === "dunkel" ? "s-sonne" : "s-mond"} />
              <span>
                {thema === "dunkel"
                  ? t("rahmen.thema_hell")
                  : t("rahmen.thema_dunkel")}
              </span>
            </button>
            <button type="button" className="nav" onClick={onAbmelden}>
              <Symbol id="s-tuer" />
              <span>{t("rahmen.abmelden")}</span>
            </button>
            <div className="person">
              <span className="kreis" aria-hidden="true">
                {kuerzel(ich.anzeigename)}
              </span>
              <span>
                {ich.anzeigename}
                <small>
                  {ich.betreiber && !mandant?.rolle
                    ? t("rahmen.betreiber")
                    : rolle}
                </small>
              </span>
            </div>
          </div>
        </nav>
        <div
          className="schleier"
          onClick={() => setOffen(false)}
          aria-hidden="true"
        />
        <div className="arbeit">
          <header className="oben">
            <button
              type="button"
              className="knopf leise nur-schmal"
              aria-expanded={offen}
              aria-controls="leiste"
              onClick={() => setOffen(true)}
            >
              <Symbol id="s-menue" />
              <span>{t("rahmen.menue")}</span>
            </button>
            <h1 className="pfad">
              {mandant?.rolle === "antrag" && !pfad.startsWith("/konto")
                ? t("rahmen.antraege")
                : mandant?.rolle === "personal" && pfad === "/"
                  ? t("rahmen.mitteilungen")
                  : titelFuer(pfad, t)}
            </h1>
            {mandant && !ohneVerzeichnis(mandant.rolle) && <Suche />}
            {mandant && <span className="mandant-hinweis">{mandant.name}</span>}
          </header>
          <main className="inhalt" id="inhalt" tabIndex={-1}>
            {children}
          </main>
          <Fusszeile />
        </div>
      </div>
    </>
  );
}

/** Suche im Kopf: Name, Anmeldename oder Adresse; Strg+K springt hinein. */
function Suche() {
  const t = useT();
  const feld = useRef<HTMLInputElement>(null);
  const [q, setQ] = useState("");
  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        feld.current?.focus();
        feld.current?.select();
      }
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  const los = (e: React.FormEvent) => {
    e.preventDefault();
    const text = q.trim();
    if (!text) return;
    setQ("");
    navigiere("/konten?" + new URLSearchParams({ q: text }).toString());
  };
  return (
    <form className="suche" role="search" onSubmit={los}>
      <svg className="sym" aria-hidden="true" focusable="false">
        <use href="#s-suche" />
      </svg>
      <input
        ref={feld}
        type="search"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        maxLength={100}
        placeholder={t("suche.platzhalter")}
        aria-label={t("suche.platzhalter")}
        aria-keyshortcuts="Control+K"
      />
      <kbd aria-hidden="true">{t("suche.taste")}</kbd>
    </form>
  );
}

function KeinMandant() {
  const t = useT();
  return (
    <div className="seite">
      <section className="panel leer">
        <p>{t("uebersicht.kein_mandant")}</p>
      </section>
    </div>
  );
}

/** Leere Seite eines Bereichs, bis er gebaut ist. */
function Leerseite({ pfad }: { pfad: string }) {
  const t = useT();
  const b = BEREICHE.find((x) => pfad.startsWith(x.pfad));
  if (!b) {
    return (
      <div className="seite">
        <section className="panel leer">
          <h2>{t("rahmen.nicht_gefunden")}</h2>
        </section>
      </div>
    );
  }
  const key = b.pfad.slice(1);
  return (
    <div className="seite">
      <section className="panel leer">
        <svg className="leer-symbol" aria-hidden="true" focusable="false">
          <use href={"#" + b.symbol} />
        </svg>
        <h2>{t(b.text)}</h2>
        <p>{t("leer." + key)}</p>
        <p className="leise">{t("leer.bald")}</p>
      </section>
    </div>
  );
}

const MANDANT_KEKS = "openexclusa-mandant";

export function App() {
  const [texte, setTexte] = useState<Texte | null>(null);
  const [ich, setIch] = useState<Ich | null | "aus">(null);
  const [pfad, setPfad] = useState(innerhalb());
  const [mandantId, setMandantId] = useState(() => {
    const ausAdresse = mandantAusAdresse();
    if (ausAdresse) return ausAdresse;
    try {
      return window.localStorage.getItem(MANDANT_KEKS) ?? "";
    } catch {
      return "";
    }
  });

  const ladeIch = useCallback(async () => {
    try {
      const i = await api<Ich>("GET", "/api/v1/ich");
      setCsrf(i.csrf);
      setIch(i);
      return i;
    } catch (e) {
      if (!(e instanceof ApiError)) console.warn(e);
      setIch("aus");
      return null;
    }
  }, []);

  useEffect(() => {
    const folgen = () => setPfad(innerhalb());
    window.addEventListener("popstate", folgen);
    return () => window.removeEventListener("popstate", folgen);
  }, []);

  useEffect(() => {
    ladeIch();
  }, [ladeIch]);

  // Gewählter Mandant: der gemerkte, sonst der erste mit Rolle, sonst der erste.
  const mandanten = ich && ich !== "aus" ? ich.mandanten : [];
  const mandant =
    mandanten.find((m) => m.id === mandantId) ??
    mandanten.find((m) => m.rolle) ??
    mandanten[0];
  const waehle = useCallback((id: string) => {
    setMandantId(id);
    try {
      window.localStorage.setItem(MANDANT_KEKS, id);
    } catch {
      // ohne Speicher gilt die Wahl nur bis zum Neuladen
    }
  }, []);

  // Erscheinungsbild des gewählten Mandanten (vor der Anmeldung: Installation).
  const [markeStand, setMarkeStand] = useState(0);
  useEffect(() => {
    const neu = () => setMarkeStand((x) => x + 1);
    window.addEventListener(MARKE_EREIGNIS, neu);
    return () => window.removeEventListener(MARKE_EREIGNIS, neu);
  }, []);
  const marke = useMarkeLaden(
    ich && ich !== "aus" ? (mandant?.id ?? "") : "",
    markeStand,
  );
  useEffect(() => {
    if (marke.name && texte) document.title = marke.name;
  }, [marke.name, texte]);

  // Texte in der Sprache der Person, mit den Benennungen des gewählten Mandanten.
  const sprache = ich && ich !== "aus" ? ich.sprache : undefined;
  const mid = mandant?.id;
  useEffect(() => {
    if (ich === null) return;
    ladeTexte(sprache, mid)
      .then((tx) => {
        setTexte(tx);
        setSprache(tx.sprache);
        document.documentElement.lang = tx.sprache;
        document.title =
          tx.benennungen["text.produkt_name"]?.one || "OpenExclusa";
      })
      .catch(() => setTexte({ sprache: "de", texte: {}, benennungen: {} }));
  }, [ich, sprache, mid]);

  if (!texte || ich === null) return null;

  const abmelden = async () => {
    try {
      await api("DELETE", "/api/v1/sitzung");
    } finally {
      window.location.assign(adresse("/anmelden"));
    }
  };

  let inhalt: ReactNode;
  if (pfad === "/einrichtung") {
    // Einrichtung im Browser (nur solange es keinen Hauptmandanten gibt).
    inhalt = (
      <Einrichtung
        onSprache={(s) =>
          void ladeTexte(s).then((tx) => {
            setTexte(tx);
            setSprache(tx.sprache);
            document.documentElement.lang = tx.sprache;
          })
        }
      />
    );
  } else if (
    ich === "aus" ||
    pfad === "/anmelden" ||
    ich.zwei_faktor_einrichten
  ) {
    inhalt = (
      <Anmeldung
        einrichten={ich !== "aus" && ich.zwei_faktor_einrichten}
        onAngemeldet={async () => {
          const i = await ladeIch();
          if (i && !i.zwei_faktor_einrichten) {
            const ziel =
              pfad === "/anmelden"
                ? weiterZiel()
                : pfad + window.location.search;
            window.location.assign(adresse(ziel));
          }
        }}
      />
    );
  } else {
    let seite: ReactNode;
    if (pfad.startsWith("/ueber")) seite = <Ueber version={ich.version} />;
    else if (pfad.startsWith("/verwaltung"))
      seite = (
        <Verwaltung
          ich={ich}
          pfad={pfad}
          mandant={mandant?.id ?? ""}
          onMandant={waehle}
        />
      );
    else if (pfad.startsWith("/konto"))
      seite = <Konto ich={ich} onGeaendert={ladeIch} />;
    else if (!mandant) seite = <KeinMandant />;
    else if (/^\/antraege\/[0-9a-f-]{36}$/i.test(pfad))
      seite = (
        <Vorgang
          key={mandant.id + pfad}
          mandant={mandant.id}
          id={pfad.slice(10)}
        />
      );
    else if (pfad.startsWith("/antraege") || mandant.rolle === "antrag")
      seite = (
        <Antraege
          key={mandant.id + window.location.search}
          mandant={mandant.id}
          rolle={mandant.rolle ?? ""}
        />
      );
    else if (pfad.startsWith("/mitteilungen") || mandant.rolle === "personal")
      seite = (
        <Mitteilungen
          key={mandant.id + pfad}
          mandant={mandant.id}
          rolle={mandant.rolle ?? ""}
        />
      );
    else if (pfad === "/")
      seite = (
        <Heute key={mandant.id} mandant={mandant.id} name={mandant.name} />
      );
    else if (pfad.startsWith("/gruppen"))
      seite = (
        <GruppenSeite key={mandant.id} mandant={mandant.id} pfad={pfad} />
      );
    else if (pfad.startsWith("/konten"))
      seite = (
        <KontenSeite
          key={mandant.id + window.location.search}
          mandant={mandant.id}
          pfad={pfad}
        />
      );
    else if (pfad.startsWith("/eintritt"))
      seite = <Eintritt key={mandant.id} mandant={mandant.id} />;
    else if (pfad.startsWith("/organisation"))
      seite = <Organisation key={mandant.id} mandant={mandant.id} />;
    else if (pfad.startsWith("/protokolle"))
      seite = (
        <ProtokollSeite
          key={mandant.id + window.location.search}
          mandant={mandant.id}
          rolle={mandant.rolle ?? ""}
        />
      );
    else seite = <Leerseite pfad={pfad} />;
    inhalt = (
      <Rahmen
        ich={ich}
        pfad={pfad}
        mandant={mandant}
        onMandant={waehle}
        onAbmelden={abmelden}
      >
        {seite}
      </Rahmen>
    );
  }
  return (
    <TexteKontext.Provider value={texte}>
      <MarkeKontext.Provider value={marke}>{inhalt}</MarkeKontext.Provider>
    </TexteKontext.Provider>
  );
}

/** Fußzeile: eigener Text des Erscheinungsbilds oder der der Familie; der
 *  Link auf die Über-Seite (Lizenz, Quellcode) bleibt immer. */
export function Fusszeile() {
  const t = useT();
  const marke = useMarke();
  return (
    <footer className="fuss">
      <span>{marke.fusszeile || "OpenExclusa · Garrulus IT"}</span>
      <a
        href={adresse("/ueber")}
        onClick={(e) => (e.preventDefault(), navigiere("/ueber"))}
      >
        {t("ueber.link")}
      </a>
    </footer>
  );
}

/** Über: Produkt, Version, Lizenz. Nicht anpassbar. */
function Ueber({ version }: { version: string }) {
  const t = useT();
  return (
    <div className="seite">
      <section className="panel ueber">
        <h2>OpenExclusa</h2>
        <p>{t("ueber.text")}</p>
        <dl className="eigenschaften">
          <dt>{t("ueber.version")}</dt>
          <dd className="mono">{version}</dd>
          <dt>{t("ueber.hersteller")}</dt>
          <dd>Garrulus IT</dd>
          <dt>{t("ueber.lizenz")}</dt>
          <dd>GNU Affero General Public License 3.0 (AGPL-3.0-only)</dd>
        </dl>
        <p className="klein-text">{t("ueber.agpl")}</p>
        <ul className="liste-schlicht">
          <li>
            <a href={adresse("/lizenzen/AGPL-3.0.txt")}>
              {t("ueber.lizenztext")}
            </a>
          </li>
          <li>
            <a href={adresse("/lizenzen/OFL-D-DIN.txt")}>
              {t("ueber.schriften")}
            </a>
          </li>
        </ul>
      </section>
    </div>
  );
}
