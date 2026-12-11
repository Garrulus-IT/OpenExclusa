// SPDX-License-Identifier: AGPL-3.0-only

// Verwaltung › Active Directory: eigene Rollen (Leser plus ausgewählte
// Aktionen), Gruppen im Verzeichnis anlegen und Gruppen einer Rolle zuordnen.
// Nur für Admins; der Server prüft dasselbe. Alle Texte aus dem Katalog.

import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import { PersonWahl, type Person } from "./Import";
import { useT } from "./texte";
import { useFrage, useMeldung } from "./Verwaltung";

interface RollenPerson {
  id: string;
  name: string;
  email: string;
  quelle: "hand" | "verzeichnis";
}

interface Rolle {
  id: string;
  name: string;
  beschreibung: string;
  aktionen: string[];
  ou_ids: string[];
  personen: RollenPerson[];
}

interface Ort {
  ou_id: string;
  dn: string;
  modus: "lesen" | "schreiben";
  gefunden: boolean;
}

interface Zuordnung {
  id: string;
  gruppe_dn: string;
  rolle: string;
  eigene_rolle_id?: string;
  eigene_rolle?: string;
}

/** Lesbarer Name eines DN („OU=Test,DC=…“ → „Test“). */
function kurz(dn: string): string {
  const m = /^[A-Za-z]+=((?:\\.|[^,])*)/.exec(dn);
  return m ? (m[1] ?? "").replace(/\\(.)/g, "$1") : dn;
}

const leer = { id: "", name: "", beschreibung: "", aktionen: [] as string[], ou_ids: [] as string[] };

export function RollenUndGruppen({ mandant, freigaben, verbunden }: { mandant: string; freigaben: Ort[]; verbunden: boolean }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const orte = freigaben.filter((f) => f.modus === "schreiben" && f.gefunden);
  const [rollen, setRollen] = useState<Rolle[] | null>(null);
  const [aktionen, setAktionen] = useState<string[]>([]);
  const [form, setForm] = useState<typeof leer | null>(null);
  const [zuweisen, setZuweisen] = useState<{ rolle: string; person: Person | null } | null>(null);
  const [stand, setStand] = useState(0);
  const laden = useCallback(async () => {
    const r = await api<{ rollen: Rolle[]; aktionen: string[] }>("GET", `/api/v1/ad/${mandant}/rollen`);
    setRollen(r.rollen);
    setAktionen(r.aktionen);
  }, [mandant]);
  useEffect(() => {
    laden().catch(() => setRollen(null));
  }, [laden]);
  if (!rollen) return null;
  const ortName = (id: string) => {
    const o = orte.find((x) => x.ou_id.toLowerCase() === id.toLowerCase());
    return o ? kurz(o.dn) : t("rollen.ort_fehlt");
  };
  const speichern = () =>
    form &&
    ausfuehren(async () => {
      const body = { name: form.name, beschreibung: form.beschreibung, aktionen: form.aktionen, ou_ids: form.ou_ids };
      if (form.id) await api("PUT", `/api/v1/ad/${mandant}/rollen/${form.id}`, body);
      else await api("POST", `/api/v1/ad/${mandant}/rollen`, body);
      setForm(null);
      setStand((x) => x + 1);
      await laden();
    }, t("konto.gespeichert"));
  const haken = (liste: string[], wert: string, an: boolean) => (an ? [...liste, wert] : liste.filter((x) => x !== wert));
  return (
    <>
      <section className="panel" id="rollen">
        <h2>{t("rollen.titel")}</h2>
        <p className="leise">{t("rollen.text")}</p>
        {rollen.length === 0 && !form && <p className="hinweis-text">{t("rollen.leer")}</p>}
        <ul className="rollen-liste">
          {rollen.map((r) => (
            <li key={r.id} className="unterpanel">
              <h3>{r.name}</h3>
              {r.beschreibung && <p className="leise">{r.beschreibung}</p>}
              <dl className="rollen-angaben">
                <dt>{t("rollen.darf")}</dt>
                <dd>{r.aktionen.map((a) => t("rollen.a_" + a)).join(", ")}</dd>
                <dt>{t("rollen.bereich")}</dt>
                <dd>{r.ou_ids.length === 0 ? t("rollen.bereich_alle") : r.ou_ids.map(ortName).join(", ")}</dd>
                <dt>{t("rollen.personen", r.personen.length)}</dt>
                <dd>
                  {r.personen.length === 0 ? (
                    t("rollen.niemand")
                  ) : (
                    <ul className="rollen-personen">
                      {r.personen.map((p) => (
                        <li key={p.id + p.quelle}>
                          <span>
                            <strong>{p.name || p.email}</strong> <small className="leise">{p.quelle === "hand" ? t("rollen.quelle_hand") : t("rollen.quelle_verzeichnis")}</small>
                          </span>
                          {p.quelle === "hand" && (
                            <button
                              type="button"
                              className="klein"
                              aria-label={t("rollen.entziehen_wem", p.name || p.email, r.name)}
                              onClick={() =>
                                ausfuehren(async () => {
                                  await api("DELETE", `/api/v1/ad/${mandant}/rollen/${r.id}/personen/${p.id}`);
                                  await laden();
                                }, t("rollen.ok_entzogen"))
                              }
                            >
                              {t("rollen.entziehen")}
                            </button>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </dd>
              </dl>
              {zuweisen?.rolle === r.id && (
                <div className="unterpanel">
                  <p className="leise">{t("rollen.zuweisen_text")}</p>
                  <PersonWahl mandant={mandant} wahl={zuweisen.person} onWahl={(p) => setZuweisen({ rolle: r.id, person: p })} />
                  <div className="reihe">
                    <button
                      type="button"
                      className="knopf voll"
                      disabled={!zuweisen.person}
                      onClick={() =>
                        ausfuehren(async () => {
                          await api("POST", `/api/v1/ad/${mandant}/rollen/${r.id}/personen`, { person_id: zuweisen.person?.id });
                          setZuweisen(null);
                          await laden();
                        }, t("rollen.ok_zugewiesen"))
                      }
                    >
                      {t("rollen.zuweisen")}
                    </button>
                    <button type="button" className="knopf" onClick={() => setZuweisen(null)}>
                      {t("verw.abbrechen")}
                    </button>
                  </div>
                </div>
              )}
              <div className="reihe">
                <button type="button" className="klein" onClick={() => setZuweisen({ rolle: r.id, person: null })}>
                  {t("rollen.zuweisen")}
                </button>
                <button type="button" className="klein" onClick={() => setForm({ id: r.id, name: r.name, beschreibung: r.beschreibung, aktionen: r.aktionen, ou_ids: r.ou_ids })}>
                  {t("rollen.aendern")}
                </button>
                <button
                  type="button"
                  className="klein gefahr"
                  onClick={() =>
                    fragen(t("rollen.frage_entfernen", r.name, r.personen.length), t("verw.entfernen"), () =>
                      ausfuehren(async () => {
                        await api("DELETE", `/api/v1/ad/${mandant}/rollen/${r.id}`);
                        setStand((x) => x + 1);
                        await laden();
                      }, t("rollen.ok_entfernt")),
                    )
                  }
                >
                  {t("verw.entfernen")}
                </button>
              </div>
            </li>
          ))}
        </ul>
        {form ? (
          <form
            className="unterpanel"
            onSubmit={(e) => {
              e.preventDefault();
              void speichern();
            }}
          >
            <h3>{form.id ? t("rollen.aendern") : t("rollen.neu")}</h3>
            <div className="raster-2">
              <label className="feld">
                <span>{t("verw.name")}</span>
                <input value={form.name} maxLength={64} required onChange={(e) => setForm({ ...form, name: e.target.value })} />
              </label>
              <label className="feld">
                <span>{t("rollen.beschreibung")}</span>
                <input value={form.beschreibung} maxLength={300} onChange={(e) => setForm({ ...form, beschreibung: e.target.value })} />
              </label>
            </div>
            <fieldset className="rollen-wahl">
              <legend>{t("rollen.darf")}</legend>
              <p className="leise">{t("rollen.darf_text")}</p>
              {aktionen.map((a) => (
                <label className="haken-feld" key={a}>
                  <input type="checkbox" checked={form.aktionen.includes(a)} onChange={(e) => setForm({ ...form, aktionen: haken(form.aktionen, a, e.target.checked) })} />
                  <span>
                    {t("rollen.a_" + a)}
                    {a === "gruppe" && <small className="block leise">{t("rollen.a_gruppe_hinweis")}</small>}
                  </span>
                </label>
              ))}
            </fieldset>
            <fieldset className="rollen-wahl">
              <legend>{t("rollen.bereich")}</legend>
              <p className="leise">{t("rollen.bereich_text")}</p>
              {orte.length === 0 && <p className="hinweis-text">{t("rollen.kein_ort")}</p>}
              {orte.map((o) => (
                <label className="haken-feld" key={o.ou_id}>
                  <input type="checkbox" checked={form.ou_ids.includes(o.ou_id)} onChange={(e) => setForm({ ...form, ou_ids: haken(form.ou_ids, o.ou_id, e.target.checked) })} />
                  <span title={o.dn}>{kurz(o.dn)}</span>
                </label>
              ))}
            </fieldset>
            <div className="reihe">
              <button className="knopf voll" disabled={form.aktionen.length === 0 || !form.name.trim()}>
                {t("verw.speichern")}
              </button>
              <button type="button" className="knopf" onClick={() => setForm(null)}>
                {t("verw.abbrechen")}
              </button>
            </div>
          </form>
        ) : (
          <button type="button" className="knopf" onClick={() => setForm({ ...leer })}>
            {t("rollen.neu")}
          </button>
        )}
        {anzeige}
        {element}
      </section>
      <GruppeAnlegen mandant={mandant} orte={orte} verbunden={verbunden} onAngelegt={() => setStand((x) => x + 1)} />
      <BerechtigteGruppen mandant={mandant} rollen={rollen} stand={stand} verbunden={verbunden} />
    </>
  );
}

function GruppeAnlegen({ mandant, orte, verbunden, onAngelegt }: { mandant: string; orte: Ort[]; verbunden: boolean; onAngelegt: () => void }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const [praefix, setPraefix] = useState<string | null>(null);
  const [neuPraefix, setNeuPraefix] = useState("");
  const [form, setForm] = useState({ ou_id: "", name: "", beschreibung: "", art: "sicherheit" });
  const [neu, setNeu] = useState<{ name: string; dn: string } | null>(null);
  useEffect(() => {
    api<{ praefix: string }>("GET", `/api/v1/ad/${mandant}/gruppen-anlegen`)
      .then((r) => {
        setPraefix(r.praefix);
        setNeuPraefix(r.praefix);
        setForm((f) => ({ ...f, name: r.praefix }));
      })
      .catch(() => setPraefix(null));
  }, [mandant]);
  if (praefix === null) return null;
  return (
    <section className="panel" id="gruppe-anlegen">
      <h2>{t("gruppen.anlegen_titel")}</h2>
      <p className="leise">{t("gruppen.anlegen_text")}</p>
      <form
        className="reihe unten"
        onSubmit={(e) => {
          e.preventDefault();
          void ausfuehren(async () => {
            await api("PUT", `/api/v1/ad/${mandant}/gruppen-anlegen`, { praefix: neuPraefix.trim() });
            setPraefix(neuPraefix.trim());
            setForm((f) => ({ ...f, name: f.name === praefix ? neuPraefix.trim() : f.name }));
          }, t("konto.gespeichert"));
        }}
      >
        <label className="feld schmal">
          <span>{t("gruppen.praefix")}</span>
          <input value={neuPraefix} maxLength={16} required onChange={(e) => setNeuPraefix(e.target.value)} />
        </label>
        <button className="knopf" disabled={neuPraefix.trim() === praefix}>
          {t("verw.speichern")}
        </button>
      </form>
      <p className="leise">{t("gruppen.praefix_text")}</p>
      {!verbunden ? (
        <p className="hinweis-text">{t("gruppen.nicht_verbunden")}</p>
      ) : orte.length === 0 ? (
        <p className="hinweis-text">{t("rollen.kein_ort")}</p>
      ) : (
        <form
          className="unterpanel"
          onSubmit={(e) => {
            e.preventDefault();
            void ausfuehren(async () => {
              setNeu(null);
              const r = await api<{ id: string; dn: string }>("POST", `/api/v1/ad/${mandant}/gruppen`, { ...form, name: form.name.trim() });
              setNeu({ name: form.name.trim(), dn: r.dn });
              setForm({ ...form, name: praefix, beschreibung: "" });
              onAngelegt();
            });
          }}
        >
          <h3>{t("gruppen.neue")}</h3>
          <div className="raster-2">
            <label className="feld">
              <span>{t("gruppen.ort")}</span>
              <select value={form.ou_id} required onChange={(e) => setForm({ ...form, ou_id: e.target.value })}>
                <option value="">{t("gruppen.ort_waehlen")}</option>
                {orte.map((o) => (
                  <option key={o.ou_id} value={o.ou_id} title={o.dn}>
                    {kurz(o.dn)}
                  </option>
                ))}
              </select>
            </label>
            <label className="feld">
              <span>{t("verw.name")}</span>
              <input value={form.name} maxLength={64} required onChange={(e) => setForm({ ...form, name: e.target.value })} />
              <small className="leise">{t("gruppen.name_hinweis", praefix)}</small>
            </label>
            <label className="feld">
              <span>{t("rollen.beschreibung")}</span>
              <input value={form.beschreibung} maxLength={256} onChange={(e) => setForm({ ...form, beschreibung: e.target.value })} />
            </label>
            <fieldset className="rollen-wahl">
              <legend>{t("gruppen.art")}</legend>
              {(["sicherheit", "verteiler"] as const).map((a) => (
                <label className="haken-feld" key={a}>
                  <input type="radio" name="gruppen-art" checked={form.art === a} onChange={() => setForm({ ...form, art: a })} />
                  <span>
                    {t("gruppen.art_" + a)}
                    <small className="block leise">{t("gruppen.art_" + a + "_text")}</small>
                  </span>
                </label>
              ))}
            </fieldset>
          </div>
          <button className="knopf voll" disabled={!form.ou_id || form.name.trim().length <= praefix.length}>
            {t("gruppen.anlegen")}
          </button>
        </form>
      )}
      {neu && (
        <p className="meldung" role="status">
          {t("gruppen.ok_angelegt", neu.name)}
          <small className="block">{neu.dn}</small>
        </p>
      )}
      {anzeige}
    </section>
  );
}

const feste = ["leser", "verwalter", "admin", "personal", "antrag"];

function BerechtigteGruppen({ mandant, rollen, stand, verbunden }: { mandant: string; rollen: Rolle[]; stand: number; verbunden: boolean }) {
  const t = useT();
  const { ausfuehren, anzeige } = useMeldung(t);
  const { fragen, element } = useFrage();
  const [liste, setListe] = useState<Zuordnung[] | null>(null);
  const [gruppen, setGruppen] = useState<{ id: string; dn: string; name: string }[]>([]);
  const [gruppe, setGruppe] = useState("");
  const [rolle, setRolle] = useState("");
  const laden = useCallback(async () => {
    const r = await api<{ gruppen: Zuordnung[] }>("GET", `/api/v1/ad/${mandant}/berechtigte-gruppen`);
    setListe(r.gruppen);
    if (verbunden) {
      api<{ gruppen: { id: string; dn: string; name: string }[] }>("GET", `/api/v1/ad/${mandant}/gruppen`)
        .then((g) => setGruppen(g.gruppen))
        .catch(() => setGruppen([]));
    }
  }, [mandant, verbunden]);
  useEffect(() => {
    laden().catch(() => setListe(null));
  }, [laden, stand]);
  if (!liste) return null;
  const rollenName = (z: Zuordnung) => (z.eigene_rolle ? t("gruppen.rolle_eigene", z.eigene_rolle) : t("konten.rolle_" + z.rolle));
  const zuordnen = () => {
    const g = gruppen.find((x) => x.id === gruppe);
    if (!g || !rolle) return;
    const eigene = rolle.startsWith("e:") ? rolle.slice(2) : "";
    const name = eigene ? t("gruppen.rolle_eigene", rollen.find((r) => r.id === eigene)?.name ?? "") : t("konten.rolle_" + rolle);
    fragen(t("gruppen.frage_berechtigen", g.name, name), t("gruppen.berechtigen"), () =>
      ausfuehren(async () => {
        await api("POST", `/api/v1/ad/${mandant}/berechtigte-gruppen`, eigene ? { gruppe_id: g.id, eigene_rolle_id: eigene } : { gruppe_id: g.id, rolle });
        setGruppe("");
        setRolle("");
        await laden();
      }, t("gruppen.ok_berechtigt", g.name)),
    );
  };
  return (
    <section className="panel" id="berechtigte-gruppen">
      <h2>{t("gruppen.berechtigt_titel")}</h2>
      <p className="leise">{t("gruppen.berechtigt_text")}</p>
      <p className="meldung warnung rollen-schutz" role="note">
        <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12" className="zeichen">
          <path d="M6 1 11 3v3.2c0 2.4-2 4.2-5 4.8-3-.6-5-2.4-5-4.8V3z" />
        </svg>{" "}
        {t("gruppen.berechtigt_schutz")}
      </p>
      {liste.length === 0 ? (
        <p className="hinweis-text">{t("gruppen.berechtigt_leer")}</p>
      ) : (
        <div className="tabelle-rahmen" tabIndex={0} role="region" aria-label={t("gruppen.berechtigt_titel")}>
          <table className="daten">
            <thead>
              <tr>
                <th>{t("gruppen.gruppe")}</th>
                <th>{t("gruppen.rolle")}</th>
                <th>{t("verw.aktionen")}</th>
              </tr>
            </thead>
            <tbody>
              {liste.map((z) => (
                <tr key={z.id}>
                  <td>
                    <strong>{kurz(z.gruppe_dn)}</strong>
                    <small className="block leise umbruch">{z.gruppe_dn}</small>
                  </td>
                  <td>{rollenName(z)}</td>
                  <td>
                    <button
                      type="button"
                      className="klein gefahr"
                      aria-label={t("gruppen.entziehen_wem", kurz(z.gruppe_dn))}
                      onClick={() =>
                        fragen(t("gruppen.frage_entziehen", kurz(z.gruppe_dn), rollenName(z)), t("verw.entfernen"), () =>
                          ausfuehren(async () => {
                            await api("DELETE", `/api/v1/ad/${mandant}/berechtigte-gruppen/${z.id}`);
                            await laden();
                          }, t("gruppen.ok_entzogen")),
                        )
                      }
                    >
                      {t("verw.entfernen")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {verbunden && (
        <form
          className="unterpanel"
          onSubmit={(e) => {
            e.preventDefault();
            zuordnen();
          }}
        >
          <h3>{t("gruppen.berechtigen")}</h3>
          <div className="raster-2">
            <label className="feld">
              <span>{t("gruppen.gruppe")}</span>
              <select value={gruppe} required onChange={(e) => setGruppe(e.target.value)}>
                <option value="">{t("ad.gruppe_waehlen")}</option>
                {gruppen.map((g) => (
                  <option key={g.id} value={g.id} title={g.dn}>
                    {g.name}
                  </option>
                ))}
              </select>
              <small className="leise">{t("gruppen.gruppe_hinweis")}</small>
            </label>
            <label className="feld">
              <span>{t("gruppen.rolle")}</span>
              <select value={rolle} required onChange={(e) => setRolle(e.target.value)}>
                <option value="">{t("gruppen.rolle_waehlen")}</option>
                <optgroup label={t("gruppen.rollen_feste")}>
                  {feste.map((r) => (
                    <option key={r} value={r}>
                      {t("konten.rolle_" + r)}
                    </option>
                  ))}
                </optgroup>
                {rollen.length > 0 && (
                  <optgroup label={t("gruppen.rollen_eigene")}>
                    {rollen.map((r) => (
                      <option key={r.id} value={"e:" + r.id}>
                        {r.name}
                      </option>
                    ))}
                  </optgroup>
                )}
              </select>
            </label>
          </div>
          <button className="knopf voll" disabled={!gruppe || !rolle}>
            {t("gruppen.berechtigen")}
          </button>
        </form>
      )}
      {anzeige}
      {element}
    </section>
  );
}
