// SPDX-License-Identifier: AGPL-3.0-only

// Personenakte: Was OpenInventar, OpenPforte und OpenChronik zu einem Konto
// wissen, live abgefragt über die objectGUID. Nur Admins und Verwalter; jedes
// Öffnen steht im Audit-Log, deshalb lädt die Akte erst auf Knopfdruck.

import { useState } from "react";
import { api, ApiError } from "./api";
import { useT, useTexte, type T } from "./texte";
import { Zst } from "./Zustand";

type Teil<D> = {
  status: "aus" | "ok" | "unbekannt";
  fehler?: string;
  daten?: D;
};

interface Leihe {
  id: string;
  nummer: string;
  modell: string;
  kategorie: string;
  ausgegeben: string;
  zurueck: string | null;
  adresse: string;
}
interface TicketKurz {
  nummer: number;
  betreff: string;
  zustand: string;
  team: string;
  adresse: string;
}
interface Seite {
  titel: string;
  bereich: string;
  adresse: string;
  auszug: string;
}
interface Akte {
  geraete: Teil<{ bekannt: boolean; offen: number; geraete: Leihe[] }>;
  tickets: Teil<TicketKurz[]>;
  wissen: Teil<Seite[]>;
  wissen_suche: string;
  frist_monate: number;
}

function tagVon(iso: string, sprache: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleDateString(sprache === "en" ? "en-GB" : "de-DE", {
        timeZone: "Europe/Berlin",
      });
}

const TICKET_OFFEN = new Set([
  "new",
  "in_progress",
  "waiting_requester",
  "waiting_third",
  "linked",
]);

function Verweis({
  href,
  children,
}: {
  href: string;
  children: React.ReactNode;
}) {
  return href ? (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  ) : (
    <>{children}</>
  );
}

function Stand({ teil, t }: { teil: Teil<unknown>; t: T }) {
  if (teil.status === "aus") return <p className="leise">{t("akte.aus")}</p>;
  if (teil.status === "unbekannt")
    return (
      <p className="leise">
        <Zst form="warn" text={t("akte.unbekannt")} /> {teil.fehler}
      </p>
    );
  return null;
}

export function Personenakte({
  mandant,
  kontoId,
}: {
  mandant: string;
  kontoId: string;
}) {
  const t = useT();
  const sprache = useTexte().sprache;
  const [akte, setAkte] = useState<Akte | null>(null);
  const [laedt, setLaedt] = useState(false);
  const [fehler, setFehler] = useState("");
  const oeffnen = async () => {
    setLaedt(true);
    setFehler("");
    try {
      setAkte(
        await api<Akte>("GET", `/api/v1/ad/${mandant}/konten/${kontoId}/akte`),
      );
    } catch (e) {
      setFehler(e instanceof ApiError ? e.message : t("akte.fehler"));
    } finally {
      setLaedt(false);
    }
  };
  if (!akte)
    return (
      <div className="unterpanel">
        <h3>{t("akte.titel")}</h3>
        <p className="leise">{t("akte.text")}</p>
        {fehler && (
          <p className="meldung fehler" role="alert">
            {fehler}
          </p>
        )}
        <button
          type="button"
          className="knopf"
          disabled={laedt}
          onClick={() => void oeffnen()}
        >
          {laedt ? t("akte.laedt") : t("akte.oeffnen")}
        </button>
      </div>
    );
  const g = akte.geraete.daten;
  const tickets = akte.tickets.daten ?? [];
  const seiten = akte.wissen.daten ?? [];
  return (
    <div className="unterpanel akte">
      <div className="reihe zwischen">
        <h3>{t("akte.titel")}</h3>
        <span className="reihe">
          <button
            type="button"
            className="klein"
            onClick={() => void oeffnen()}
            disabled={laedt}
          >
            {t("akte.neu_laden")}
          </button>
          <button type="button" className="klein" onClick={() => setAkte(null)}>
            {t("akte.schliessen")}
          </button>
        </span>
      </div>
      <p className="leise">{t("akte.protokolliert", akte.frist_monate)}</p>

      <h4>{t("akte.geraete")}</h4>
      <Stand teil={akte.geraete} t={t} />
      {akte.geraete.status === "ok" && g && !g.bekannt && (
        <p className="leise">{t("akte.geraete_unbekannt")}</p>
      )}
      {akte.geraete.status === "ok" && g?.bekannt && (
        <>
          <p>
            <Zst
              form={g.offen > 0 ? "warn" : "ok"}
              text={
                g.offen > 0
                  ? t("akte.geraete_offen", g.offen)
                  : t("akte.geraete_alle_zurueck")
              }
            />
          </p>
          {g.geraete.length > 0 && (
            <ul className="liste-schlicht">
              {g.geraete.map((x) => (
                <li key={x.id + x.ausgegeben} className="reihe zwischen">
                  <span>
                    <Verweis href={x.adresse}>
                      <span className="mono">{x.nummer}</span>
                    </Verweis>{" "}
                    · {x.kategorie} · {x.modell}
                  </span>
                  <span className="leise">
                    {x.zurueck
                      ? t("akte.zurueck_am", tagVon(x.zurueck, sprache))
                      : t("akte.seit", tagVon(x.ausgegeben, sprache))}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}

      <h4>{t("akte.tickets")}</h4>
      <Stand teil={akte.tickets} t={t} />
      {akte.tickets.status === "ok" &&
        (tickets.length === 0 ? (
          <p className="leise">{t("akte.tickets_keine")}</p>
        ) : (
          <ul className="liste-schlicht">
            {tickets.map((x) => (
              <li key={x.nummer} className="reihe zwischen">
                <Verweis href={x.adresse}>
                  #{x.nummer} {x.betreff}
                </Verweis>
                <Zst
                  form={TICKET_OFFEN.has(x.zustand) ? "warn" : "ok"}
                  text={
                    TICKET_OFFEN.has(x.zustand)
                      ? t("akte.ticket_offen")
                      : t("akte.ticket_erledigt")
                  }
                />
              </li>
            ))}
          </ul>
        ))}
      <p className="leise klein-text">{t("akte.tickets_hinweis")}</p>

      <h4>{t("akte.wissen")}</h4>
      <Stand teil={akte.wissen} t={t} />
      {akte.wissen.status === "ok" &&
        (seiten.length === 0 ? (
          <p className="leise">{t("akte.wissen_keine", akte.wissen_suche)}</p>
        ) : (
          <ul className="liste-schlicht">
            {seiten.map((x, i) => (
              <li key={i}>
                <Verweis href={x.adresse}>{x.titel}</Verweis>
                {x.bereich ? (
                  <span className="leise"> · {x.bereich}</span>
                ) : null}
                {x.auszug ? (
                  <div className="leise klein-text">{x.auszug}</div>
                ) : null}
              </li>
            ))}
          </ul>
        ))}
    </div>
  );
}
