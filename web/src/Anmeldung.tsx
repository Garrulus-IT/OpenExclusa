// SPDX-License-Identifier: AGPL-3.0-only

import { Siegel, Wortmarke, Zeichen } from "./Zeichen";
import { useMemo, useState, type FormEvent } from "react";
import { qrMitRand } from "./qr";
import { api, ApiError, setCsrf } from "./api";
import { useT, useTexte } from "./texte";
import { dateiAdresse, logoAdresse, useMarke } from "./markeLaufzeit";
import { Fusszeile } from "./App";

// QR-Code als SVG aus der Modulmatrix (eigener Kodierer, qr.ts), ohne
// innerHTML (die Adresse enthält die E-Mail-Adresse). Feste helle Farben,
// weil Scanner hellen Grund brauchen. Passt der Text nicht (über 213 Bytes),
// bleibt das Feld leer; der Schlüssel steht daneben auch als Text.
export function QRCode({ text, label }: { text: string; label: string }) {
  const matrix = useMemo(() => qrMitRand(text, 2) ?? [], [text]);
  const n = matrix.length;
  const pfad = useMemo(() => {
    let d = "";
    matrix.forEach((zeile, y) =>
      zeile.forEach((an, x) => {
        if (an) d += `M${x} ${y}h1v1h-1z`;
      }),
    );
    return d;
  }, [matrix]);
  return (
    <svg
      className="qr"
      viewBox={`0 0 ${n} ${n}`}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect width={n} height={n} fill="#fff" />
      <path d={pfad} fill="#14202e" />
    </svg>
  );
}

export function CodeListe({ codes }: { codes: string[] }) {
  const t = useT();
  return (
    <div className="meldung warnung">
      <strong>{t("zweifaktor.codes_titel")}</strong>
      <p>{t("zweifaktor.codes_hilfe")}</p>
      <ul className="codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
    </div>
  );
}

function Kopf() {
  const tx = useTexte();
  const marke = useMarke();
  return (
    <div className="marke-kopf">
      {marke.dateien.anmeldebild && <img className="anmelde-bild" src={dateiAdresse(marke, "anmeldebild")} alt="" />}
      {marke.logo.hell ? (
        <span className="logo-platte gross">
          <img src={logoAdresse(marke, false)} alt="" />
        </span>
      ) : (
        <Zeichen />
      )}
      <Wortmarke name={marke.name || (tx.benennungen["text.produkt_name"]?.one ?? "OpenExclusa")} />
      {marke.hinweis_anmeldung && <p className="anmelde-hinweis">{marke.hinweis_anmeldung}</p>}
    </div>
  );
}

function fehlerText(e: unknown, t: ReturnType<typeof useT>) {
  if (e instanceof ApiError && e.status !== 0 && !/^\d+$/.test(e.message))
    return e.message;
  return t("anmeldung.fehler");
}

/** Zwei-Faktor einrichten: Schlüssel holen, Code bestätigen, Codes zeigen. */
export function ZweiFaktorEinrichten({
  onFertig,
  pflicht,
}: {
  onFertig: () => void;
  pflicht: boolean;
}) {
  const t = useT();
  const [daten, setDaten] = useState<{ geheimnis: string; uri: string } | null>(
    null,
  );
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [fehler, setFehler] = useState("");
  const [laeuft, setLaeuft] = useState(false);

  async function starten() {
    setFehler("");
    try {
      setDaten(await api("POST", "/api/v1/zwei-faktor/einrichten", {}));
    } catch (e) {
      setFehler(fehlerText(e, t));
    }
  }
  async function bestaetigen(e: FormEvent) {
    e.preventDefault();
    setLaeuft(true);
    setFehler("");
    try {
      const r = await api<{ csrf: string; wiederherstellungscodes: string[] }>(
        "POST",
        "/api/v1/zwei-faktor/bestaetigen",
        { code: code.trim() },
      );
      setCsrf(r.csrf);
      setCodes(r.wiederherstellungscodes);
    } catch (err) {
      setFehler(fehlerText(err, t));
    } finally {
      setLaeuft(false);
    }
  }
  if (codes) {
    return (
      <div>
        <CodeListe codes={codes} />
        <button className="knopf voll" onClick={onFertig}>
          {t("zweifaktor.fertig")}
        </button>
      </div>
    );
  }
  return (
    <div>
      <h2>{t("zweifaktor.titel")}</h2>
      {pflicht && <p>{t("zweifaktor.erklaerung")}</p>}
      {!daten ? (
        <button className="knopf voll" onClick={starten}>
          {t("zweifaktor.einrichten")}
        </button>
      ) : (
        <form onSubmit={bestaetigen}>
          <QRCode text={daten.uri} label={t("zweifaktor.titel")} />
          <p className="feld">
            <span>{t("zweifaktor.schluessel")}</span>
            <code>{daten.geheimnis}</code>
          </p>
          <label className="feld">
            <span>{t("anmeldung.code")}</span>
            <input
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              required
            />
          </label>
          <button className="knopf voll" disabled={laeuft}>
            {laeuft ? t("anmeldung.laeuft") : t("zweifaktor.bestaetigen")}
          </button>
        </form>
      )}
      {fehler && (
        <p className="meldung fehler" role="alert">
          {fehler}
        </p>
      )}
    </div>
  );
}

type Schritt = "passwort" | "code" | "einrichten";

// Rückkehr vom Firmen-Login (SSO): feste Codes vom Server, keine Texte vom IdP.
const ssoCodes = [
  "abgelaufen",
  "abgebrochen",
  "abgelehnt",
  "keine-rechte",
  "nicht-erreichbar",
  "zu-viele",
  "fehler",
];
function ssoAusAdresse(): string {
  const q = new URLSearchParams(window.location.search);
  const v = q.get("sso") ?? "";
  if (v) {
    q.delete("sso");
    window.history.replaceState(
      null,
      "",
      window.location.pathname + (q.size ? "?" + q.toString() : ""),
    );
  }
  return v;
}

/** Anmeldung: Passwort, dann Code; ist 2FA Pflicht, gleich einrichten. */
export function Anmeldung({
  onAngemeldet,
  einrichten = false,
}: {
  onAngemeldet: () => void;
  einrichten?: boolean;
}) {
  const marke = useMarke();
  const t = useT();
  const [sso] = useState(ssoAusAdresse);
  const [schritt, setSchritt] = useState<Schritt>(
    einrichten ? "einrichten" : sso === "zweiter-faktor" ? "code" : "passwort",
  );
  const [email, setEmail] = useState("");
  const [passwort, setPasswort] = useState("");
  const [code, setCode] = useState("");
  const [fehler, setFehler] = useState(
    ssoCodes.includes(sso) ? t("sso." + sso) : "",
  );
  const [laeuft, setLaeuft] = useState(false);
  const [hinweis, setHinweis] = useState("");

  function fertig(r: {
    csrf?: string;
    zwei_faktor_einrichten?: boolean;
    wiederherstellungscodes_offen?: number;
  }) {
    setCsrf(r.csrf);
    if (r.zwei_faktor_einrichten) {
      setSchritt("einrichten");
      return;
    }
    if (typeof r.wiederherstellungscodes_offen === "number")
      setHinweis(t("anmeldung.codes_offen", r.wiederherstellungscodes_offen));
    onAngemeldet();
  }

  async function senden(e: FormEvent) {
    e.preventDefault();
    setLaeuft(true);
    setFehler("");
    try {
      if (schritt === "passwort") {
        const r = await api<{
          zweiter_faktor?: boolean;
          csrf?: string;
          zwei_faktor_einrichten?: boolean;
        }>("POST", "/api/v1/sitzung", {
          email: email.trim(),
          passwort,
        });
        setPasswort("");
        if (r.zweiter_faktor) setSchritt("code");
        else fertig(r);
      } else {
        fertig(
          await api("POST", "/api/v1/sitzung/zweiter-faktor", {
            code: code.trim(),
          }),
        );
      }
    } catch (err) {
      setFehler(fehlerText(err, t));
      if (
        err instanceof ApiError &&
        err.status === 401 &&
        schritt === "code" &&
        /abgelaufen|expired/i.test(err.message)
      )
        setSchritt("passwort");
    } finally {
      setLaeuft(false);
    }
  }

  async function firmenLogin() {
    setFehler("");
    if (!email.includes("@")) {
      setFehler(t("anmeldung.sso_email"));
      return;
    }
    setLaeuft(true);
    try {
      const r = await api<{ weiterleitung: string }>(
        "POST",
        "/api/v1/sitzung/sso",
        { email: email.trim() },
      );
      window.location.assign(r.weiterleitung);
    } catch (err) {
      setFehler(fehlerText(err, t));
      setLaeuft(false);
    }
  }

  return (
    <main className="anmeldung">
      <div className="anmeldung-spalte">
        <div className="panel">
          <Kopf />
          {schritt === "einrichten" ? (
            <ZweiFaktorEinrichten pflicht onFertig={onAngemeldet} />
          ) : (
            <form onSubmit={senden}>
              <h1 className="sr">{t("anmeldung.titel")}</h1>
              {schritt === "passwort" ? (
                <>
                  <label className="feld">
                    <span>{t("anmeldung.email")}</span>
                    <input
                      type="text"
                      autoComplete="username"
                      spellCheck={false}
                      autoCapitalize="none"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                      autoFocus
                    />
                  </label>
                  <label className="feld">
                    <span>{t("anmeldung.passwort")}</span>
                    <input
                      type="password"
                      autoComplete="current-password"
                      value={passwort}
                      onChange={(e) => setPasswort(e.target.value)}
                      required
                    />
                  </label>
                </>
              ) : (
                <label className="feld">
                  <span>{t("anmeldung.code")}</span>
                  <input
                    autoComplete="one-time-code"
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                    required
                    autoFocus
                  />
                  <small>{t("anmeldung.code_hilfe")}</small>
                </label>
              )}
              <button className="knopf voll" disabled={laeuft}>
                {laeuft
                  ? t("anmeldung.laeuft")
                  : schritt === "passwort"
                    ? t("anmeldung.anmelden")
                    : t("anmeldung.weiter")}
              </button>
              {schritt === "passwort" && (
                <button
                  type="button"
                  className="knopf"
                  disabled={laeuft}
                  onClick={() => void firmenLogin()}
                >
                  {t("anmeldung.sso")}
                </button>
              )}
              {fehler && (
                <p className="meldung fehler" role="alert">
                  {fehler}
                </p>
              )}
              {hinweis && <p className="meldung">{hinweis}</p>}
            </form>
          )}
        </div>
        {marke.siegel && <Siegel t={t} />}
        <Fusszeile />
      </div>
    </main>
  );
}
