// SPDX-License-Identifier: AGPL-3.0-only

// Gruppen: Übersicht der Gruppen in den freigegebenen OUs mit leeren und
// ungenutzten Gruppen, „Wer hat Zugriff?“ (Mitglieder samt verschachtelter
// Gruppen) und „Warum hat die Person das?“ (Gruppen eines Kontos mit Weg).
// Nur lesend. Alle Texte aus dem Katalog.

import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "./api";
import { navigiere } from "./App";
import { adresse } from "./basis";
import { useT, type T } from "./texte";
import { Zst } from "./Zustand";
import { Einrichten, ouPfad, useStatus } from "./Verzeichnis";
import { useFrage, useMeldung } from "./Verwaltung";
import { PersonWahl, type Person } from "./Import";

interface GruppeZeile {
  id: string;
  dn: string;
  name: string;
  beschreibung?: string;
  art: "sicherheit" | "verteiler";
  mitglieder: number;
  mitglieder_mehr?: boolean;
  mail?: string;
  privilegiert: boolean;
  mit_rolle?: boolean;
  verwendet: string[];
  leer: boolean;
  ungenutzt: boolean;
  aenderbar: boolean;
}

interface Mitglied {
  entfernbar?: boolean;
  id: string;
  dn: string;
  name: string;
  anmeldename?: string;
  art: "konto" | "gruppe" | "rechner" | "sonst";
  deaktiviert?: boolean;
  ueber: string[];
}

interface Weg {
  id: string;
  dn: string;
  name: string;
  privilegiert: boolean;
  ueber: string[];
  in_freigabe: boolean;
}

/** Kennzeichen einer Gruppe: Zeichen und Wort. */
function Kennzeichen({ g, t }: { g: GruppeZeile; t: T }) {
  return (
    <span className="zst-liste">
      {g.mit_rolle ? (
        <Zst form="geschuetzt" text={t("gruppen.k_rolle")} />
      ) : (
        g.privilegiert && (
          <Zst form="geschuetzt" text={t("gruppen.k_geschuetzt")} />
        )
      )}
      {g.leer && <Zst form="aus" text={t("gruppen.k_leer")} />}
      {g.ungenutzt && <Zst form="warn" text={t("gruppen.k_ungenutzt")} />}
      {!g.leer && !g.privilegiert && !g.mit_rolle && (
        <Zst form="ok" text={t("gruppen.k_in_gebrauch")} />
      )}
    </span>
  );
}

/** Weg über verschachtelte Gruppen; leere Einträge liegen außerhalb der Freigaben. */
function WegText({ ueber, t }: { ueber: string[]; t: T }) {
  if (ueber.length === 0) return <span>{t("gruppen.direkt")}</span>;
  return (
    <span>
      {t(
        "gruppen.ueber",
        ueber.map((x) => x || t("gruppen.ausserhalb")).join(" › "),
      )}
    </span>
  );
}

export function GruppenSeite({
  mandant,
  pfad,
}: {
  mandant: string;
  pfad: string;
}) {
  const t = useT();
  const { status, fehler } = useStatus(mandant);
  const { ausfuehren, anzeige } = useMeldung(t);
  const id = pfad.split("/")[2] ?? "";
  const such = new URLSearchParams(window.location.search);
  const [q, setQ] = useState(such.get("q") ?? "");
  const [filter, setFilter] = useState(such.get("filter") ?? "");
  const [liste, setListe] = useState<GruppeZeile[] | null>(null);
  const [gekuerzt, setGekuerzt] = useState(false);
  const laden = useCallback(async () => {
    const r = await api<{ gruppen: GruppeZeile[]; gekuerzt: boolean }>(
      "GET",
      `/api/v1/ad/${mandant}/gruppen/uebersicht`,
    );
    setListe(r.gruppen);
    setGekuerzt(r.gekuerzt);
  }, [mandant]);
  useEffect(() => {
    if (status?.anbindung) void ausfuehren(laden);
  }, [status, laden, ausfuehren]);
  const sichtbar = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (liste ?? []).filter(
      (g) =>
        (!s ||
          g.name.toLowerCase().includes(s) ||
          (g.beschreibung ?? "").toLowerCase().includes(s)) &&
        (filter === "" ||
          (filter === "leer" && g.leer) ||
          (filter === "ungenutzt" && g.ungenutzt) ||
          (filter === "rolle" && g.mit_rolle) ||
          (filter === "verteiler" && g.art === "verteiler")),
    );
  }, [liste, q, filter]);
  if (fehler) return <p className="meldung fehler">{fehler}</p>;
  if (!status) return <p>{t("verw.laedt")}</p>;
  const zahl = (f: (g: GruppeZeile) => boolean) =>
    (liste ?? []).filter(f).length;
  return (
    <div className={"seite breit" + (id ? " mit-detail" : "")}>
      <Einrichten status={status} t={t} />
      {status.anbindung && (
        <div className="spalten-ad">
          <section className="panel">
            <h2>{t("gruppen.seite_titel")}</h2>
            <p className="leise">{t("gruppen.seite_text")}</p>
            <form
              className="filter"
              role="search"
              onSubmit={(e) => e.preventDefault()}
            >
              <label className="feld">
                <span>{t("gruppen.suchen")}</span>
                <input
                  type="search"
                  value={q}
                  maxLength={100}
                  onChange={(e) => setQ(e.target.value)}
                />
              </label>
              <label className="feld schmal">
                <span>{t("gruppen.zeigen")}</span>
                <select
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                >
                  <option value="">
                    {t("gruppen.f_alle", liste?.length ?? 0)}
                  </option>
                  <option value="leer">
                    {t(
                      "gruppen.f_leer",
                      zahl((g) => g.leer),
                    )}
                  </option>
                  <option value="ungenutzt">
                    {t(
                      "gruppen.f_ungenutzt",
                      zahl((g) => g.ungenutzt),
                    )}
                  </option>
                  <option value="rolle">
                    {t(
                      "gruppen.f_rolle",
                      zahl((g) => !!g.mit_rolle),
                    )}
                  </option>
                  <option value="verteiler">
                    {t(
                      "gruppen.f_verteiler",
                      zahl((g) => g.art === "verteiler"),
                    )}
                  </option>
                </select>
              </label>
            </form>
            {filter === "ungenutzt" && (
              <p className="leise">{t("gruppen.ungenutzt_text")}</p>
            )}
            {anzeige}
            {gekuerzt && (
              <p className="hinweis-text">{t("gruppen.gekuerzt")}</p>
            )}
            {liste && sichtbar.length === 0 && (
              <p className="leise">{t("gruppen.kein_konto")}</p>
            )}
            {sichtbar.length > 0 && (
              <div
                className="tabelle-rahmen"
                tabIndex={0}
                role="region"
                aria-label={t("gruppen.seite_titel")}
              >
                <table className="daten gruppen-tabelle">
                  <thead>
                    <tr>
                      <th>{t("gruppen.gruppe")}</th>
                      <th className="nur-breit">{t("gruppen.art")}</th>
                      <th className="zahl">{t("gruppen.mitglieder")}</th>
                      <th className="nur-breit">{t("ad.zustand")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sichtbar.map((g) => (
                      <tr
                        key={g.id}
                        aria-current={id === g.id ? "true" : undefined}
                      >
                        <td>
                          <a
                            href={adresse("/gruppen/" + g.id)}
                            onClick={(e) => (
                              e.preventDefault(),
                              navigiere(
                                "/gruppen/" + g.id + window.location.search,
                              )
                            )}
                          >
                            {g.name}
                          </a>
                          {g.beschreibung && (
                            <small className="block leise">
                              {g.beschreibung}
                            </small>
                          )}
                          <small className="block leise">{ouPfad(g.dn)}</small>
                          <span className="nur-schmal">
                            <small className="block">
                              {t("gruppen.art_" + g.art)}
                            </small>
                            <Kennzeichen g={g} t={t} />
                            {g.verwendet.length > 0 && (
                              <small className="block leise">
                                {t(
                                  "gruppen.verwendet",
                                  g.verwendet
                                    .map((v) => t("gruppen.v_" + v))
                                    .join(", "),
                                )}
                              </small>
                            )}
                          </span>
                        </td>
                        <td className="nur-breit">
                          {t("gruppen.art_" + g.art)}
                        </td>
                        <td className="zahl">
                          {g.mitglieder_mehr
                            ? t("gruppen.mehr_als", g.mitglieder)
                            : g.mitglieder}
                        </td>
                        <td className="nur-breit">
                          <Kennzeichen g={g} t={t} />
                          {g.verwendet.length > 0 && (
                            <small className="block leise">
                              {t(
                                "gruppen.verwendet",
                                g.verwendet
                                  .map((v) => t("gruppen.v_" + v))
                                  .join(", "),
                              )}
                            </small>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          {id && (
            <GruppeDetail
              key={id}
              mandant={mandant}
              id={id}
              zeile={liste?.find((g) => g.id === id)}
            />
          )}
        </div>
      )}
    </div>
  );
}

function GruppeDetail({
  mandant,
  id,
  zeile,
}: {
  mandant: string;
  id: string;
  zeile?: GruppeZeile;
}) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [d, setD] = useState<{
    gruppe: { id: string; dn: string; name: string };
    mitglieder: Mitglied[];
    ausserhalb: number;
    verschachtelt: number;
    gekuerzt: boolean;
    mit_rolle: boolean;
    darf_pflegen?: boolean;
  } | null>(null);
  const [nurKonten, setNurKonten] = useState(false);
  const [grund, setGrund] = useState("");
  const laden = useCallback(
    async () =>
      setD(await api("GET", `/api/v1/ad/${mandant}/gruppen/${id}/mitglieder`)),
    [mandant, id],
  );
  useEffect(() => {
    void ausfuehren(laden);
  }, [laden, ausfuehren]);
  // Aufnehmen und Entfernen über das Konto: Besitzer, Vier-Augen und Schutz
  // gelten wie dort.
  const pflege = (konto: string, aktion: "hinzu" | "weg", ok: string) =>
    ausfuehren(async () => {
      const r = await api<{ bestaetigung?: string; anfrage?: string; besitzer?: string[] }>(
        "POST",
        `/api/v1/ad/${mandant}/konten/${konto}/gruppen`,
        { gruppe_id: id, aktion, grund },
      );
      setGrund("");
      await laden();
      if (r.bestaetigung) return t("sicher.wartet");
      if (r.anfrage) return t("besitz.wartet_meldung", (r.besitzer ?? []).join(", "));
      return ok;
    });
  const liste = (d?.mitglieder ?? []).filter(
    (m) => !nurKonten || m.art === "konto",
  );
  const konten = (d?.mitglieder ?? []).filter((m) => m.art === "konto");
  return (
    <section className="panel detail" aria-labelledby="gruppe-titel">
      <div className="kopfzeile">
        <h2 id="gruppe-titel">
          {d?.gruppe.name ?? zeile?.name ?? t("verw.laedt")}
        </h2>
        <button
          type="button"
          className="knopf leise"
          aria-label={t("ad.schliessen")}
          onClick={() => navigiere("/gruppen" + window.location.search)}
        >
          ×
        </button>
      </div>
      {anzeige}
      {d && (
        <>
          {zeile && <Kennzeichen g={zeile} t={t} />}
          <p className="leise umbruch">{d.gruppe.dn}</p>
          {zeile?.mail && (
            <p>
              {t("gruppen.mail")}: <span className="mono">{zeile.mail}</span>
            </p>
          )}
          {d.mit_rolle && (
            <p className="meldung warnung">{t("gruppen.detail_rolle")}</p>
          )}
          {!d.mit_rolle && !zeile?.privilegiert && (
            <Besitzer mandant={mandant} id={id} aenderbar={!!zeile?.aenderbar} />
          )}
          {d.darf_pflegen && (
            <Aufnehmen
              mandant={mandant}
              grund={grund}
              setGrund={setGrund}
              vorhanden={new Set(d.mitglieder.filter((m) => m.ueber.length === 0).map((m) => m.id))}
              onAufnehmen={(k) => void pflege(k.id, "hinzu", t("gruppen.ok_aufgenommen", k.name))}
            />
          )}
          <h3>{t("gruppen.wer_zugriff")}</h3>
          <p>
            {t(
              "gruppen.zusammen",
              konten.length,
              konten.filter((m) => m.ueber.length > 0).length,
            )}
            {d.ausserhalb > 0 && (
              <> {t("gruppen.ausserhalb_zahl", d.ausserhalb)}</>
            )}
          </p>
          {d.gekuerzt && (
            <p className="hinweis-text">{t("gruppen.mitglieder_gekuerzt")}</p>
          )}
          <label className="haken-feld">
            <input
              type="checkbox"
              checked={nurKonten}
              onChange={(e) => setNurKonten(e.target.checked)}
            />
            <span>{t("gruppen.nur_konten")}</span>
          </label>
          {liste.length === 0 ? (
            <p className="hinweis-text">{t("gruppen.keine_mitglieder")}</p>
          ) : (
            <ul className="mitglieder-liste">
              {liste.map((m) => (
                <li key={m.id}>
                  <span className="mitglied-kopf">
                    {m.art === "konto" ? (
                      <a
                        href={adresse("/konten/" + m.id)}
                        onClick={(e) => (
                          e.preventDefault(),
                          navigiere("/konten/" + m.id)
                        )}
                      >
                        {m.name || m.anmeldename}
                      </a>
                    ) : m.art === "gruppe" ? (
                      <a
                        href={adresse("/gruppen/" + m.id)}
                        onClick={(e) => (
                          e.preventDefault(),
                          navigiere("/gruppen/" + m.id)
                        )}
                      >
                        {m.name}
                      </a>
                    ) : (
                      <span>{m.name}</span>
                    )}
                    <small className="leise">{t("gruppen.m_" + m.art)}</small>
                    {m.deaktiviert && (
                      <Zst form="aus" text={t("ad.z_deaktiviert")} />
                    )}
                  </span>
                  <small className="block leise">
                    {m.anmeldename && m.art === "konto" ? (
                      <span className="mono">{m.anmeldename}</span>
                    ) : null}
                    {m.anmeldename && m.art === "konto" ? " · " : null}
                    <WegText ueber={m.ueber} t={t} />
                  </small>
                  {m.entfernbar && (
                    <button
                      type="button"
                      className="klein gefahr"
                      aria-label={t("gruppen.entfernen_aus", m.name || m.anmeldename || "", d.gruppe.name)}
                      onClick={() =>
                        fragen(
                          t("gruppen.frage_entfernen", m.name || m.anmeldename || "", d.gruppe.name),
                          t("gruppen.entfernen"),
                          () => void pflege(m.id, "weg", t("gruppen.ok_entfernt", m.name || m.anmeldename || "")),
                        )
                      }
                    >
                      {t("gruppen.entfernen")}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      {element}
    </section>
  );
}

/** Konto suchen und in die Gruppe aufnehmen (A10). */
function Aufnehmen({
  mandant,
  grund,
  setGrund,
  vorhanden,
  onAufnehmen,
}: {
  mandant: string;
  grund: string;
  setGrund: (g: string) => void;
  vorhanden: Set<string>;
  onAufnehmen: (k: { id: string; name: string }) => void;
}) {
  const t = useT();
  const [q, setQ] = useState("");
  const [treffer, setTreffer] = useState<{ id: string; name: string; anmeldename: string; geschuetzt?: boolean }[] | null>(null);
  const suchen = async () => {
    if (q.trim().length < 2) return;
    const r = await api<{ konten: { id: string; name: string; anmeldename: string; geschuetzt?: boolean }[] }>(
      "GET",
      `/api/v1/ad/${mandant}/konten?q=${encodeURIComponent(q.trim())}`,
    );
    setTreffer(r.konten.slice(0, 10));
  };
  return (
    <div className="gruppe-aufnehmen">
      <h3>{t("gruppen.aufnehmen")}</h3>
      <form
        className="reihe"
        onSubmit={(e) => {
          e.preventDefault();
          void suchen();
        }}
      >
        <input
          aria-label={t("gruppen.konto_suchen")}
          placeholder={t("gruppen.konto_suchen")}
          value={q}
          maxLength={64}
          onChange={(e) => setQ(e.target.value)}
        />
        <button className="knopf">{t("gruppen.konto_suchen_knopf")}</button>
      </form>
      <label className="feld">
        <span>{t("gruppen.grund")}</span>
        <input value={grund} maxLength={300} onChange={(e) => setGrund(e.target.value)} />
      </label>
      {treffer && treffer.length === 0 && <p className="hinweis-text">{t("gruppen.kein_konto")}</p>}
      {treffer && treffer.length > 0 && (
        <ul className="liste-schlicht">
          {treffer.map((k) => (
            <li key={k.id} className="reihe zwischen">
              <span>
                {k.name} <span className="leise mono">{k.anmeldename}</span>
              </span>
              {vorhanden.has(k.id) ? (
                <Zst form="ok" text={t("gruppen.schon_mitglied")} />
              ) : k.geschuetzt ? (
                <Zst form="geschuetzt" text={t("ad.z_geschuetzt")} />
              ) : (
                <button type="button" className="klein" onClick={() => onAufnehmen({ id: k.id, name: k.name || k.anmeldename })}>
                  {t("gruppen.aufnehmen_knopf")}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** In der Kontoansicht: alle Gruppen, in denen das Konto wirksam ist, mit Weg. */
export function GruppenWege({
  mandant,
  kontoId,
}: {
  mandant: string;
  kontoId: string;
}) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [d, setD] = useState<{ gruppen: Weg[]; gekuerzt: boolean } | null>(
    null,
  );
  const [offen, setOffen] = useState(false);
  return (
    <details
      className="gruppen-wege"
      open={offen}
      onToggle={(e) => {
        const o = (e.currentTarget as HTMLDetailsElement).open;
        setOffen(o);
        if (o && !d)
          void ausfuehren(async () =>
            setD(
              await api(
                "GET",
                `/api/v1/ad/${mandant}/konten/${kontoId}/gruppen-wege`,
              ),
            ),
          );
      }}
    >
      <summary>{t("gruppen.warum")}</summary>
      <p className="leise">{t("gruppen.warum_text")}</p>
      {anzeige}
      {d && (
        <>
          <p>
            {t(
              "gruppen.wirksam",
              d.gruppen.length,
              d.gruppen.filter((g) => g.ueber.length > 0).length,
            )}
          </p>
          {d.gekuerzt && (
            <p className="hinweis-text">{t("gruppen.mitglieder_gekuerzt")}</p>
          )}
          <ul className="mitglieder-liste">
            {d.gruppen.map((g) => (
              <li key={g.id}>
                <span className="mitglied-kopf">
                  {g.in_freigabe ? (
                    <a
                      href={adresse("/gruppen/" + g.id)}
                      onClick={(e) => (
                        e.preventDefault(),
                        navigiere("/gruppen/" + g.id)
                      )}
                    >
                      {g.name}
                    </a>
                  ) : (
                    <span title={g.dn}>{g.name}</span>
                  )}
                  {g.privilegiert && (
                    <Zst form="geschuetzt" text={t("gruppen.k_geschuetzt")} />
                  )}
                </span>
                <small className="block leise">
                  <WegText ueber={g.ueber} t={t} />
                </small>
              </li>
            ))}
          </ul>
        </>
      )}
    </details>
  );
}

/** Besitzer einer Gruppe: Sie stimmen Aufnahmen zu. Pflegen dürfen Admins. */
function Besitzer({ mandant, id, aenderbar }: { mandant: string; id: string; aenderbar: boolean }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [d, setD] = useState<{ besitzer: { id: string; name: string; email: string }[]; darf_aendern: boolean } | null>(null);
  const [neu, setNeu] = useState<Person | null>(null);
  const [offen, setOffen] = useState(false);
  const laden = useCallback(async () => setD(await api("GET", `/api/v1/ad/${mandant}/gruppen/${id}/besitzer`)), [mandant, id]);
  useEffect(() => {
    laden().catch(() => setD(null));
  }, [laden]);
  if (!d) return null;
  const pflegen = d.darf_aendern && aenderbar;
  return (
    <div className="unterpanel besitzer">
      <h3>{t("besitz.besitzer", d.besitzer.length)}</h3>
      <p className="leise">{d.besitzer.length > 0 ? t("besitz.besitzer_text") : t("besitz.keine")}</p>
      {d.besitzer.length > 0 && (
        <ul className="mitglieder-liste">
          {d.besitzer.map((b) => (
            <li key={b.id} className="mitglied-kopf">
              <span>
                <strong>{b.name || b.email}</strong> <small className="leise">{b.email}</small>
              </span>
              {pflegen && (
                <button
                  type="button"
                  className="klein"
                  aria-label={t("besitz.entfernen_wen", b.name || b.email)}
                  onClick={() =>
                    fragen(t("besitz.frage_entfernen", b.name || b.email), t("verw.entfernen"), () =>
                      ausfuehren(async () => {
                        await api("DELETE", `/api/v1/ad/${mandant}/gruppen/${id}/besitzer/${b.id}`);
                        await laden();
                      }),
                    )
                  }
                >
                  {t("verw.entfernen")}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {pflegen &&
        (offen ? (
          <>
            <PersonWahl mandant={mandant} wahl={neu} onWahl={setNeu} />
            <div className="reihe">
              <button
                type="button"
                className="knopf voll"
                disabled={!neu}
                onClick={() =>
                  ausfuehren(async () => {
                    await api("POST", `/api/v1/ad/${mandant}/gruppen/${id}/besitzer`, { person_id: neu?.id });
                    setNeu(null);
                    setOffen(false);
                    await laden();
                  }, t("besitz.ok_eingetragen"))
                }
              >
                {t("besitz.eintragen")}
              </button>
              <button type="button" className="knopf" onClick={() => (setOffen(false), setNeu(null))}>
                {t("verw.abbrechen")}
              </button>
            </div>
          </>
        ) : (
          <button type="button" className="klein" onClick={() => setOffen(true)}>
            {t("besitz.eintragen")}
          </button>
        ))}
      {anzeige}
      {element}
    </div>
  );
}
