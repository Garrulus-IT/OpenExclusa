// SPDX-License-Identifier: AGPL-3.0-only

// Einrichtung im Browser: läuft, solange es noch keinen Hauptmandanten gibt.
// Der Link aus `openexclusa installieren` trägt das Token im Fragment
// (…/einrichtung#<Token>); die Seite tauscht es beim Server gegen ein
// HttpOnly-Cookie und entfernt es aus der Adresszeile. Drei Schritte:
// Hauptmandant und erster Admin, Adresse und HTTPS, Prüfen und Fertig.

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError } from "./api";
import { Siegel, Wortmarke, Zeichen } from "./Zeichen";
import { datum, useT, useTexte } from "./texte";

interface HTTPSInfo {
  art: "eigene-ca" | "hochgeladen";
  namen: string[];
  fingerabdruck: string;
  gueltig_bis: string;
  aussteller: string;
  ca_fingerabdruck?: string;
  wurzel_pem?: string;
}

interface Vorschlag {
  adressen: string[];
  token_gueltig_min: number;
  https?: HTTPSInfo;
}

type Schritt = "laden" | "konto" | "https" | "pruefen" | "fertig" | "abgeschlossen" | "ungueltig";

const SCHRITTE: { id: Schritt; text: string }[] = [
  { id: "konto", text: "einr.schritt_konto" },
  { id: "https", text: "einr.schritt_https" },
  { id: "pruefen", text: "einr.schritt_pruefen" },
];

function meldungAus(e: unknown, t: ReturnType<typeof useT>) {
  if (e instanceof ApiError && e.status !== 0 && !/^\d+$/.test(e.message)) return e.message;
  return t("anmeldung.fehler");
}

function adressListe(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Wurzel als Datei anbieten (sie ist kein Geheimnis). */
function wurzelLaden(pem: string) {
  const url = URL.createObjectURL(new Blob([pem], { type: "application/x-x509-ca-cert" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "openexclusa-wurzel.crt";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function Zertifikat({ info }: { info: HTTPSInfo }) {
  const t = useT();
  const tx = useTexte();
  return (
    <dl className="dl einr-dl">
      <div className="dl-paar">
        <dt>{t("einr.zert_art")}</dt>
        <dd>{t(info.art === "eigene-ca" ? "einr.art_eigene" : "einr.art_hochgeladen")}</dd>
      </div>
      <div className="dl-paar">
        <dt>{t("einr.zert_namen")}</dt>
        <dd>{info.namen.join(", ")}</dd>
      </div>
      <div className="dl-paar">
        <dt>{t("einr.zert_gueltig")}</dt>
        <dd>{datum(info.gueltig_bis, tx.sprache)}</dd>
      </div>
      {info.ca_fingerabdruck && (
        <div className="dl-paar">
          <dt>{t("einr.zert_wurzel")}</dt>
          <dd className="mono fingerabdruck">{info.ca_fingerabdruck}</dd>
        </div>
      )}
      <div className="dl-paar">
        <dt>{t("einr.zert_fingerabdruck")}</dt>
        <dd className="mono fingerabdruck">{info.fingerabdruck}</dd>
      </div>
    </dl>
  );
}

function Rahmen({ schritt, children, onSprache }: { schritt: Schritt; children: ReactNode; onSprache: (s: "de" | "en") => void }) {
  const t = useT();
  const tx = useTexte();
  const nr = SCHRITTE.findIndex((s) => s.id === schritt);
  return (
    <main className="anmeldung einrichtung">
      <div className="anmeldung-spalte">
        <div className="panel">
          <div className="einr-kopf">
            <div className="marke-kopf">
              <Zeichen />
              <Wortmarke name={tx.benennungen["text.produkt_name"]?.one ?? "OpenExclusa"} />
            </div>
            <button
              type="button"
              className="knopf klein"
              lang={tx.sprache === "de" ? "en" : "de"}
              onClick={() => onSprache(tx.sprache === "de" ? "en" : "de")}
            >
              {tx.sprache === "de" ? "English" : "Deutsch"}
            </button>
          </div>
          <h1 className="einr-titel">{t("einr.titel")}</h1>
          {nr >= 0 && (
            <ol className="einr-schritte" aria-label={t("einr.schritte")}>
              {SCHRITTE.map((s, i) => (
                <li key={s.id} className={i < nr ? "erledigt" : i === nr ? "aktuell" : ""} aria-current={i === nr ? "step" : undefined}>
                  <span className="einr-nr" aria-hidden="true">
                    {i + 1}
                  </span>
                  <span>{t(s.text)}</span>
                </li>
              ))}
            </ol>
          )}
          {children}
        </div>
        <Siegel t={t} />
      </div>
    </main>
  );
}

export function Einrichtung({ onSprache }: { onSprache: (s: "de" | "en") => void }) {
  const t = useT();
  const [schritt, setSchritt] = useState<Schritt>("laden");
  const [vorschlag, setVorschlag] = useState<Vorschlag | null>(null);
  const [fehler, setFehler] = useState("");
  const [laeuft, setLaeuft] = useState(false);
  // Schritt 1
  const [mandant, setMandant] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [passwort, setPasswort] = useState("");
  const [passwort2, setPasswort2] = useState("");
  // Schritt 2
  const [adressen, setAdressen] = useState("");
  const [art, setArt] = useState<"eigene-ca" | "hochgeladen">("eigene-ca");
  const [zertifikat, setZertifikat] = useState("");
  const [schluessel, setSchluessel] = useState("");
  const [https, setHttps] = useState<HTTPSInfo | null>(null);
  // Ergebnis
  const [ergebnis, setErgebnis] = useState<{ adresse: string; https: HTTPSInfo } | null>(null);
  const titel = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    const token = window.location.hash.slice(1);
    // Das Token gehört nicht in Verlauf, Lesezeichen oder Bildschirmfotos.
    if (token) window.history.replaceState(null, "", window.location.pathname);
    const laden = async () => {
      try {
        // Läuft schon der eigentliche Server, gibt es nichts einzurichten
        // (und das Token geht nicht an ihn).
        const g = await api<{ einrichtung?: boolean }>("GET", "/api/v1/gesund");
        if (!g.einrichtung) {
          setSchritt("abgeschlossen");
          return;
        }
        const v = token
          ? await api<Vorschlag>("POST", "/api/v1/einrichtung/start", { token })
          : await api<Vorschlag>("GET", "/api/v1/einrichtung");
        setVorschlag(v);
        setAdressen(v.adressen.join("\n"));
        if (v.https) setHttps(v.https);
        setSchritt("konto");
      } catch (e) {
        if (e instanceof ApiError && (e.status === 410 || e.status === 404)) {
          setSchritt("abgeschlossen");
          return;
        }
        setFehler(meldungAus(e, t));
        setSchritt("ungueltig");
      }
    };
    void laden();
    // nur einmal beim Öffnen
  }, []);

  // Beim Wechsel des Schritts den Fokus auf die Überschrift des Schritts
  // (nicht beim ersten Laden: da beginnt man oben).
  const erster = useRef(true);
  useEffect(() => {
    if (schritt === "laden") return;
    if (erster.current) {
      erster.current = false;
      return;
    }
    titel.current?.focus();
  }, [schritt]);

  function weiterKonto(e: FormEvent) {
    e.preventDefault();
    setFehler("");
    if (passwort.length < 12) {
      setFehler(t("einr.passwort_kurz"));
      return;
    }
    if (passwort !== passwort2) {
      setFehler(t("einr.passwort_ungleich"));
      return;
    }
    setSchritt("https");
  }

  async function zertifikatHolen(e: FormEvent) {
    e.preventDefault();
    setFehler("");
    setLaeuft(true);
    try {
      const r = await api<HTTPSInfo>("POST", "/api/v1/einrichtung/https", {
        art,
        adressen: adressListe(adressen),
        zertifikat: art === "hochgeladen" ? zertifikat : "",
        schluessel: art === "hochgeladen" ? schluessel : "",
      });
      setHttps(r);
      setSchluessel("");
    } catch (err) {
      setHttps(null);
      setFehler(meldungAus(err, t));
    } finally {
      setLaeuft(false);
    }
  }

  async function abschliessen() {
    setFehler("");
    setLaeuft(true);
    try {
      const r = await api<{ adresse: string; https: HTTPSInfo }>("POST", "/api/v1/einrichtung/fertig", {
        mandant: mandant.trim(),
        admin: { name: name.trim(), email: email.trim(), passwort },
        adressen: https?.namen ?? adressListe(adressen),
      });
      setPasswort("");
      setPasswort2("");
      setErgebnis(r);
      setSchritt("fertig");
    } catch (err) {
      setFehler(meldungAus(err, t));
    } finally {
      setLaeuft(false);
    }
  }

  const fehlerZeile = fehler ? (
    <p className="meldung fehler" role="alert">
      {fehler}
    </p>
  ) : null;

  const h2 = (text: string) => (
    <h2 ref={titel} tabIndex={-1} className="einr-h2">
      {text}
    </h2>
  );

  let inhalt: ReactNode;
  switch (schritt) {
    case "laden":
      inhalt = <p aria-live="polite">{t("verw.laedt")}</p>;
      break;
    case "ungueltig":
      inhalt = (
        <>
          {h2(t("einr.ungueltig_titel"))}
          {fehlerZeile}
          <p>{t("einr.ungueltig_hilfe")}</p>
          <pre className="einr-befehl">sudo openexclusa einrichtungslink</pre>
        </>
      );
      break;
    case "abgeschlossen":
      inhalt = (
        <>
          {h2(t("einr.abgeschlossen_titel"))}
          <p>{t("einr.abgeschlossen_text")}</p>
          <a className="knopf voll" href="/anmelden">
            {t("einr.zur_anmeldung")}
          </a>
        </>
      );
      break;
    case "konto":
      inhalt = (
        <form onSubmit={weiterKonto}>
          {h2(t("einr.konto_titel"))}
          <p className="klein-text">{t("einr.konto_hilfe", vorschlag?.token_gueltig_min ?? 120)}</p>
          <label className="feld">
            <span>{t("einr.mandant")}</span>
            <input value={mandant} onChange={(e) => setMandant(e.target.value)} maxLength={100} autoComplete="organization" required />
            <small>{t("einr.mandant_hilfe")}</small>
          </label>
          <label className="feld">
            <span>{t("einr.admin_name")}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={100} autoComplete="name" required />
          </label>
          <label className="feld">
            <span>{t("einr.email")}</span>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="username"
              spellCheck={false}
              autoCapitalize="none"
              required
            />
          </label>
          <label className="feld">
            <span>{t("anmeldung.passwort")}</span>
            <input type="password" value={passwort} onChange={(e) => setPasswort(e.target.value)} autoComplete="new-password" minLength={12} required />
            <small>{t("einr.passwort_hilfe")}</small>
          </label>
          <label className="feld">
            <span>{t("einr.passwort2")}</span>
            <input type="password" value={passwort2} onChange={(e) => setPasswort2(e.target.value)} autoComplete="new-password" required />
          </label>
          {fehlerZeile}
          <button className="knopf voll">{t("einr.weiter")}</button>
        </form>
      );
      break;
    case "https":
      inhalt = (
        <form onSubmit={zertifikatHolen}>
          {h2(t("einr.https_titel"))}
          <label className="feld">
            <span>{t("einr.adressen")}</span>
            <textarea
              rows={3}
              value={adressen}
              onChange={(e) => {
                setAdressen(e.target.value);
                setHttps(null);
              }}
              spellCheck={false}
              autoCapitalize="none"
              required
            />
            <small>{t("einr.adressen_hilfe")}</small>
          </label>
          <fieldset className="einr-wahl">
            <legend>{t("einr.zertifikat")}</legend>
            <label className="schalter">
              <input
                type="radio"
                name="art"
                checked={art === "eigene-ca"}
                onChange={() => {
                  setArt("eigene-ca");
                  setHttps(null);
                }}
              />
              <span>
                <b>{t("einr.art_eigene")}</b>
                <small>{t("einr.art_eigene_hilfe")}</small>
              </span>
            </label>
            <label className="schalter">
              <input
                type="radio"
                name="art"
                checked={art === "hochgeladen"}
                onChange={() => {
                  setArt("hochgeladen");
                  setHttps(null);
                }}
              />
              <span>
                <b>{t("einr.art_hochgeladen")}</b>
                <small>{t("einr.art_hochgeladen_hilfe")}</small>
              </span>
            </label>
          </fieldset>
          {art === "hochgeladen" && (
            <>
              <PemFeld label={t("einr.zert_pem")} wert={zertifikat} setze={setZertifikat} platzhalter="-----BEGIN CERTIFICATE-----" />
              <PemFeld label={t("einr.schluessel_pem")} wert={schluessel} setze={setSchluessel} platzhalter="-----BEGIN PRIVATE KEY-----" />
            </>
          )}
          {https ? (
            <div className="meldung" role="status">
              <strong>{t("einr.zert_bereit")}</strong>
              <Zertifikat info={https} />
            </div>
          ) : null}
          {fehlerZeile}
          <div className="reihe einr-knoepfe">
            <button type="button" className="knopf" onClick={() => setSchritt("konto")}>
              {t("einr.zurueck")}
            </button>
            <button className="knopf" disabled={laeuft}>
              {laeuft ? t("anmeldung.laeuft") : art === "eigene-ca" ? t("einr.erzeugen") : t("einr.pruefen_knopf")}
            </button>
            <button type="button" className="knopf voll" disabled={!https} onClick={() => setSchritt("pruefen")}>
              {t("einr.weiter")}
            </button>
          </div>
        </form>
      );
      break;
    case "pruefen":
      inhalt = (
        <div>
          {h2(t("einr.pruefen_titel"))}
          <dl className="dl einr-dl">
            <div className="dl-paar">
              <dt>{t("einr.mandant")}</dt>
              <dd>{mandant}</dd>
            </div>
            <div className="dl-paar">
              <dt>{t("einr.admin_name")}</dt>
              <dd>{name}</dd>
            </div>
            <div className="dl-paar">
              <dt>{t("einr.email")}</dt>
              <dd>{email}</dd>
            </div>
            <div className="dl-paar">
              <dt>{t("einr.adresse")}</dt>
              <dd className="mono">https://{https?.namen[0]}</dd>
            </div>
          </dl>
          {https && <Zertifikat info={https} />}
          <p className="klein-text">{t("einr.pruefen_hilfe")}</p>
          {fehlerZeile}
          <div className="reihe einr-knoepfe">
            <button type="button" className="knopf" onClick={() => setSchritt("https")}>
              {t("einr.zurueck")}
            </button>
            <button type="button" className="knopf voll" disabled={laeuft} onClick={() => void abschliessen()}>
              {laeuft ? t("anmeldung.laeuft") : t("einr.abschliessen")}
            </button>
          </div>
        </div>
      );
      break;
    case "fertig":
      inhalt = (
        <div>
          {h2(t("einr.fertig_titel"))}
          <p>{t("einr.fertig_text")}</p>
          {ergebnis?.https.wurzel_pem && (
            <div className="meldung warnung">
              <strong>{t("einr.wurzel_titel")}</strong>
              <p>{t("einr.wurzel_text")}</p>
              <p className="mono fingerabdruck">{ergebnis.https.ca_fingerabdruck}</p>
              <button type="button" className="knopf" onClick={() => wurzelLaden(ergebnis.https.wurzel_pem ?? "")}>
                {t("einr.wurzel_laden")}
              </button>
            </div>
          )}
          <ol className="schritte">
            <li>{t("einr.danach_1")}</li>
            <li>{t("einr.danach_2")}</li>
            <li>{t("einr.danach_3")}</li>
          </ol>
          {ergebnis && (
            <a className="knopf voll" href={ergebnis.adresse + "/anmelden"}>
              {t("einr.zur_anmeldung_unter", ergebnis.adresse)}
            </a>
          )}
        </div>
      );
      break;
  }
  return (
    <Rahmen schritt={schritt} onSprache={onSprache}>
      {inhalt}
    </Rahmen>
  );
}

/** Feld für PEM-Text, dazu die Auswahl einer Datei (gelesen im Browser). */
function PemFeld({ label, wert, setze, platzhalter }: { label: string; wert: string; setze: (s: string) => void; platzhalter: string }) {
  const t = useT();
  return (
    <>
      <label className="feld">
        <span>{label}</span>
        <textarea rows={4} className="mono" value={wert} onChange={(e) => setze(e.target.value)} placeholder={platzhalter} spellCheck={false} required />
      </label>
      <input
        className="einr-datei"
        type="file"
        accept=".pem,.crt,.cer,.key,text/plain"
        aria-label={t("einr.datei_waehlen", label)}
        onChange={async (e) => {
          const f = e.target.files?.[0];
          if (f && f.size < 64000) setze(await f.text());
        }}
      />
    </>
  );
}
