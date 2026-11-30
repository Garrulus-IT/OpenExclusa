// SPDX-License-Identifier: AGPL-3.0-only

// QR-Code erzeugen (ISO/IEC 18004, Byte-Modus, Fehlerkorrektur M, Versionen
// 1 bis 10). Gleicher Aufbau wie internal/etikett/qr.go; beide werden gegen
// dieselben Testvektoren geprüft (web/test/qr-vektoren.json). Ohne fremde
// Bibliothek.

/** Fehlerkorrektur-Bytes je Block und zwei Gruppen (Anzahl, Datenbytes) für M. */
export const BLOECKE_M: readonly (readonly [number, number, number, number, number])[] = [
  [0, 0, 0, 0, 0],
  [10, 1, 16, 0, 0],
  [16, 1, 28, 0, 0],
  [26, 1, 44, 0, 0],
  [18, 2, 32, 0, 0],
  [24, 2, 43, 0, 0],
  [16, 4, 27, 0, 0],
  [18, 4, 31, 0, 0],
  [22, 2, 38, 2, 39],
  [22, 3, 36, 2, 37],
  [26, 4, 43, 1, 44],
];

export const AUSRICHTUNG: readonly (readonly number[])[] = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
];

export function datenBytes(v: number): number {
  const b = BLOECKE_M[v]!;
  return b[1] * b[2] + b[3] * b[4];
}

// --- GF(2^8) ------------------------------------------------------------------

export const EXP = new Uint8Array(512);
export const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]!;
}

export function gfMul(a: number, b: number): number {
  return a === 0 || b === 0 ? 0 : EXP[LOG[a]! + LOG[b]!]!;
}

function rsDivisor(grad: number): number[] {
  const res = new Array<number>(grad).fill(0);
  res[grad - 1] = 1;
  let root = 1;
  for (let i = 0; i < grad; i++) {
    for (let j = 0; j < res.length; j++) {
      res[j] = gfMul(res[j]!, root);
      if (j + 1 < res.length) res[j]! ^= res[j + 1]!;
    }
    root = gfMul(root, 2);
  }
  return res;
}

export function rsRest(daten: ArrayLike<number>, div: number[]): number[] {
  const res = new Array<number>(div.length).fill(0);
  for (let k = 0; k < daten.length; k++) {
    const f = daten[k]! ^ res[0]!;
    res.shift();
    res.push(0);
    for (let i = 0; i < div.length; i++) res[i]! ^= gfMul(div[i]!, f);
  }
  return res;
}

// --- Funktionsmuster ------------------------------------------------------------

export interface Matrix {
  version: number;
  groesse: number;
  modul: boolean[][];
  funktion: boolean[][];
}

export function leereMatrix(v: number): Matrix {
  const s = 17 + 4 * v;
  const m: Matrix = {
    version: v,
    groesse: s,
    modul: Array.from({ length: s }, () => new Array<boolean>(s).fill(false)),
    funktion: Array.from({ length: s }, () => new Array<boolean>(s).fill(false)),
  };
  zeichneFunktion(m);
  return m;
}

function setze(m: Matrix, x: number, y: number, dunkel: boolean) {
  m.modul[y]![x] = dunkel;
  m.funktion[y]![x] = true;
}

function suchmuster(m: Matrix, cx: number, cy: number) {
  for (let dy = -4; dy <= 4; dy++)
    for (let dx = -4; dx <= 4; dx++) {
      const x = cx + dx;
      const y = cy + dy;
      if (x < 0 || y < 0 || x >= m.groesse || y >= m.groesse) continue;
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      setze(m, x, y, d !== 2 && d !== 4);
    }
}

function zeichneFunktion(m: Matrix) {
  for (let i = 0; i < m.groesse; i++) {
    setze(m, 6, i, i % 2 === 0);
    setze(m, i, 6, i % 2 === 0);
  }
  suchmuster(m, 3, 3);
  suchmuster(m, m.groesse - 4, 3);
  suchmuster(m, 3, m.groesse - 4);
  const al = AUSRICHTUNG[m.version]!;
  for (let i = 0; i < al.length; i++)
    for (let j = 0; j < al.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === al.length - 1) || (i === al.length - 1 && j === 0)) continue;
      for (let dy = -2; dy <= 2; dy++)
        for (let dx = -2; dx <= 2; dx++) setze(m, al[i]! + dx, al[j]! + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  zeichneFormat(m, 0, 0);
  if (m.version >= 7) {
    const b = versionsBits(m.version);
    for (let i = 0; i < 18; i++) {
      const bit = ((b >> i) & 1) === 1;
      const a = m.groesse - 11 + (i % 3);
      const c = Math.floor(i / 3);
      setze(m, a, c, bit);
      setze(m, c, a, bit);
    }
  }
}

export function versionsBits(v: number): number {
  let rem = v;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
  return (v << 12) | rem;
}

/** Format: Stufe (M = 0, L = 1, H = 2, Q = 3) und Maske, mit BCH und XOR. */
export function formatBits(stufe: number, maske: number): number {
  const daten = (stufe << 3) | maske;
  let rem = daten;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  return ((daten << 10) | rem) ^ 0x5412;
}

/** Lage der 15 Formatbits, beide Kopien: [x, y] je Bit. */
export function formatLage(groesse: number): [number, number][][] {
  const a: [number, number][] = [];
  const b: [number, number][] = [];
  for (let i = 0; i <= 5; i++) a.push([8, i]);
  a.push([8, 7], [8, 8], [7, 8]);
  for (let i = 9; i < 15; i++) a.push([14 - i, 8]);
  for (let i = 0; i < 8; i++) b.push([groesse - 1 - i, 8]);
  for (let i = 8; i < 15; i++) b.push([8, groesse - 15 + i]);
  return [a, b];
}

function zeichneFormat(m: Matrix, stufe: number, maske: number) {
  const bits = formatBits(stufe, maske);
  for (const kopie of formatLage(m.groesse)) kopie.forEach(([x, y], i) => setze(m, x, y, ((bits >> i) & 1) === 1));
  setze(m, 8, m.groesse - 8, true);
}

export function maskiert(maske: number, x: number, y: number): boolean {
  switch (maske) {
    case 0:
      return (x + y) % 2 === 0;
    case 1:
      return y % 2 === 0;
    case 2:
      return x % 3 === 0;
    case 3:
      return (x + y) % 3 === 0;
    case 4:
      return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5:
      return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6:
      return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default:
      return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

/** Reihenfolge der Datenmodule (Zickzack von rechts unten). */
export function* datenModule(m: Matrix): Generator<[number, number]> {
  for (let right = m.groesse - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < m.groesse; vert++)
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const aufwaerts = ((right + 1) & 2) === 0;
        const y = aufwaerts ? m.groesse - 1 - vert : vert;
        if (!m.funktion[y]![x]) yield [x, y];
      }
  }
}

// --- Kodieren -------------------------------------------------------------------

function codewoerter(v: number, daten: Uint8Array): number[] {
  const kap = datenBytes(v) * 8;
  const bits: number[] = [];
  const add = (val: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  add(0b0100, 4);
  add(daten.length, v >= 10 ? 16 : 8);
  daten.forEach((c) => add(c, 8));
  add(0, Math.min(4, kap - bits.length));
  while (bits.length % 8) bits.push(0);
  const bytes: number[] = [];
  for (let i = 0; i < bits.length; i += 8) bytes.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  for (let pad = 0xec; bytes.length < datenBytes(v); pad ^= 0xec ^ 0x11) bytes.push(pad);
  const [ec, n1, d1, n2, d2] = BLOECKE_M[v]!;
  const div = rsDivisor(ec);
  const db: number[][] = [];
  const eb: number[][] = [];
  let pos = 0;
  for (const [n, d] of [
    [n1, d1],
    [n2, d2],
  ] as [number, number][])
    for (let i = 0; i < n; i++) {
      const blk = bytes.slice(pos, pos + d);
      pos += d;
      db.push(blk);
      eb.push(rsRest(blk, div));
    }
  const out: number[] = [];
  for (let i = 0; i < Math.max(d1, d2); i++) for (const b of db) if (i < b.length) out.push(b[i]!);
  for (let i = 0; i < ec; i++) for (const b of eb) out.push(b[i]!);
  return out;
}

function strafe(mod: boolean[][]): number {
  const s = mod.length;
  let res = 0;
  const geschichte = (h: number[], lauf: number) => {
    if (h[0] === 0) lauf += s;
    h.pop();
    h.unshift(lauf);
  };
  const muster = (h: number[]) => {
    const n = h[1]!;
    const kern = n > 0 && h[2] === n && h[3] === n * 3 && h[4] === n && h[5] === n;
    return (kern && h[0]! >= n * 4 && h[6]! >= n ? 1 : 0) + (kern && h[6]! >= n * 4 && h[0]! >= n ? 1 : 0);
  };
  for (const spalte of [false, true])
    for (let y = 0; y < s; y++) {
      let farbe = false;
      let lauf = 0;
      const h = [0, 0, 0, 0, 0, 0, 0];
      for (let x = 0; x < s; x++) {
        const c = (spalte ? mod[x]![y] : mod[y]![x])!;
        if (c === farbe) {
          lauf++;
          if (lauf === 5) res += 3;
          else if (lauf > 5) res++;
        } else {
          geschichte(h, lauf);
          if (!farbe) res += muster(h) * 40;
          farbe = c;
          lauf = 1;
        }
      }
      if (farbe) {
        geschichte(h, lauf);
        lauf = 0;
      }
      lauf += s;
      geschichte(h, lauf);
      res += muster(h) * 40;
    }
  for (let y = 0; y < s - 1; y++)
    for (let x = 0; x < s - 1; x++) {
      const c = mod[y]![x];
      if (c === mod[y]![x + 1] && c === mod[y + 1]![x] && c === mod[y + 1]![x + 1]) res += 3;
    }
  let dunkel = 0;
  for (const r of mod) for (const c of r) if (c) dunkel++;
  const total = s * s;
  const k = Math.ceil(Math.abs(dunkel * 20 - total * 10) / total) - 1;
  return res + k * 10;
}

export interface QR {
  version: number;
  groesse: number;
  modul: boolean[][];
}

/** Kodiert Text (UTF-8) mit der kleinsten passenden Version; null, wenn er nicht passt. */
export function erzeugeQR(text: string | Uint8Array): QR | null {
  const daten = typeof text === "string" ? new TextEncoder().encode(text) : text;
  let v = 0;
  for (let ver = 1; ver <= 10; ver++)
    if (4 + (ver >= 10 ? 16 : 8) + 8 * daten.length <= datenBytes(ver) * 8) {
      v = ver;
      break;
    }
  if (!v) return null;
  const cw = codewoerter(v, daten);
  const m = leereMatrix(v);
  let i = 0;
  for (const [x, y] of datenModule(m)) {
    if (i < cw.length * 8) m.modul[y]![x] = ((cw[i >> 3]! >> (7 - (i & 7))) & 1) === 1;
    i++;
  }
  let beste = -1;
  let besteStrafe = 0;
  let besteMod: boolean[][] = [];
  for (let maske = 0; maske < 8; maske++) {
    const mm = m.modul.map((r, y) => r.map((c, x) => (!m.funktion[y]![x] && maskiert(maske, x, y) ? !c : c)));
    const kopie: Matrix = { ...m, modul: mm };
    zeichneFormat(kopie, 0, maske);
    const p = strafe(mm);
    if (beste < 0 || p < besteStrafe) {
      beste = maske;
      besteStrafe = p;
      besteMod = mm;
    }
  }
  return { version: v, groesse: m.groesse, modul: besteMod };
}

/** Matrix mit Ruhezone, wie sie die Oberfläche zeichnet. */
export function qrMitRand(text: string, rand: number): boolean[][] | null {
  const q = erzeugeQR(text);
  if (!q) return null;
  const s = q.groesse + 2 * rand;
  return Array.from({ length: s }, (_, y) =>
    Array.from({ length: s }, (_, x) => {
      const mx = x - rand;
      const my = y - rand;
      return mx >= 0 && my >= 0 && mx < q.groesse && my < q.groesse && q.modul[my]![mx]!;
    }),
  );
}
