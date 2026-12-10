/**
 * Whether a host's `xn--` labels are valid punycode.
 *
 * WHATWG `URL` is meant to refuse an ASCII label that starts with `xn--` but
 * does not decode, yet some runtimes accept one as is (Node 24 parses
 * `https://xn--zz.example/`). Redirect URI matching refuses such hosts itself,
 * so every runtime and every language reads the same hosts.
 *
 * @module
 */

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const MAX_INT = 0x7fffffff;

function digitOf(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 22; // 0-9 are 26-35
  if (code >= 0x41 && code <= 0x5a) return code - 0x41;
  if (code >= 0x61 && code <= 0x7a) return code - 0x61;
  return -1;
}

function adapt(delta: number, points: number, first: boolean): number {
  delta = first ? Math.floor(delta / DAMP) : Math.floor(delta / 2);
  delta += Math.floor(delta / points);
  let k = 0;
  while (delta > ((BASE - T_MIN) * T_MAX) / 2) {
    delta = Math.floor(delta / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * delta) / (delta + SKEW));
}

/** RFC 3492 decoding, or `null` when `input` is not valid punycode. */
export function decodePunycode(input: string): string | null {
  const delimiter = input.lastIndexOf("-");
  const output: number[] = [];
  for (let j = 0; j < Math.max(delimiter, 0); j++) {
    const code = input.charCodeAt(j);
    if (code >= 0x80) return null;
    output.push(code);
  }
  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;
  for (let index = delimiter >= 0 ? delimiter + 1 : 0; index < input.length;) {
    const previous = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (index >= input.length) return null;
      const digit = digitOf(input.charCodeAt(index++));
      if (digit < 0) return null;
      if (digit > Math.floor((MAX_INT - i) / w)) return null;
      i += digit * w;
      const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
      if (digit < t) break;
      if (w > Math.floor(MAX_INT / (BASE - t))) return null;
      w *= BASE - t;
    }
    const length = output.length + 1;
    bias = adapt(i - previous, length, previous === 0);
    if (Math.floor(i / length) > MAX_INT - n) return null;
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff) return null;
    output.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...output);
}

function validAceLabel(label: string): boolean {
  const decoded = decodePunycode(label.slice(4));
  if (!decoded) return false;
  if ([...decoded].every((char) => char.charCodeAt(0) < 0x80)) return true;
  try {
    return new URL(`http://${decoded}/`).hostname === label;
  } catch {
    return false;
  }
}

/** `true` when a label of `hostname` starts with `xn--` and is not valid punycode. */
export function hasInvalidAceLabel(hostname: string): boolean {
  return hostname
    .split(".")
    .some((label) => label.startsWith("xn--") && !validAceLabel(label));
}
