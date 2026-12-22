// SPDX-License-Identifier: AGPL-3.0-only

// Umschalter: Menü mit den anderen Programmen des Verbunds. Nur Verweise; was sie
// zeigen, bestätigt ein Admin unter Verwaltung › Verbund. Ohne Bestätigung
// erscheint nichts.

import { useEffect, useId, useState } from "react";
import { api } from "./api";
import { useT } from "./texte";

export function Umschalter({ klasse = "umschalter-knopf" }: { klasse?: string }) {
  const t = useT();
  const id = useId();
  const [liste, setListe] = useState<{ name: string; adresse: string }[]>([]);
  useEffect(() => {
    api<{ verweise: { name: string; adresse: string }[] }>("GET", "/api/v1/verbund/verweise").then(
      (r) => setListe(r.verweise),
      () => undefined, // Der Umschalter ist Beiwerk; ohne ihn fehlt nichts.
    );
  }, []);
  if (!liste.length) return null;
  return (
    <>
      <button type="button" className={klasse} popoverTarget={id} title={t("verbund.umschalter")}>
        <svg className="i" viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true">
          {[5, 12, 19].flatMap((x) => [5, 12, 19].map((y) => <circle key={`${x}-${y}`} cx={x} cy={y} r="2" />))}
        </svg>
        <span className={klasse === "umschalter-knopf" ? "umschalter-text" : undefined}>{t("verbund.umschalter")}</span>
      </button>
      <ul
        id={id}
        popover="auto"
        className="umschalter-liste"
        onBeforeToggle={(e) => {
          // Neben dem Knopf, aber immer im Fenster.
          const k = document.querySelector(`[popovertarget="${CSS.escape(id)}"]`)?.getBoundingClientRect();
          if (!k) return;
          const s = e.currentTarget.style;
          s.left = Math.max(8, Math.min(k.left, window.innerWidth - 248)) + "px";
          s.top = Math.min(k.bottom + 4, window.innerHeight - 48 * liste.length - 24) + "px";
        }}
      >
        {liste.map((x) => (
          <li key={x.adresse}>
            <a href={x.adresse} rel="noreferrer">
              {x.name}
            </a>
          </li>
        ))}
      </ul>
    </>
  );
}
