// SPDX-License-Identifier: AGPL-3.0-only

// Zustand als Form mit Wort (nie nur Farbe), wie in der Kontenliste.

export type ZstForm = "ok" | "krit" | "warn" | "aus" | "geschuetzt";

export function Zst({ form, text }: { form: ZstForm; text: string }) {
  return (
    <span className={"zst ad-" + form}>
      <svg aria-hidden="true" focusable="false" viewBox="0 0 12 12">
        {form === "ok" && <circle cx="6" cy="6" r="5" />}
        {form === "krit" && <path d="M3.5 1h5L11 3.5v5L8.5 11h-5L1 8.5v-5z" />}
        {form === "warn" && <path d="M6 1l5 10H1z" />}
        {form === "aus" && <circle cx="6" cy="6" r="4.2" fill="none" strokeWidth="1.6" />}
        {form === "geschuetzt" && <path d="M6 0.8l5.2 5.2L6 11.2 0.8 6z" />}
      </svg>
      {text}
    </span>
  );
}
