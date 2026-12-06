/**
 * Whether a WHATWG URL `hostname` (already normalized, so IPv4 is dotted
 * decimal and IPv6 is bracketed hex) is on a private network: `localhost`, a `*.localhost`
 * name, or an IP literal that is not publicly routable (loopback, private,
 * shared, link-local, unique-local, multicast, unspecified, documentation,
 * benchmarking, 6to4 and other special-purpose ranges, as
 * `conformance/vectors/private-address.json` lists). An IPv4-mapped or NAT64
 * (`64:ff9b::/96`) IPv6 address is judged by the IPv4 address it carries.
 * Other names are not resolved, so they always count as public.
 */
export function isPrivateNetworkHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  const v4 = parseIpv4(host);
  if (v4) return !isPublicIpv4(v4);
  if (host.startsWith("[") && host.endsWith("]")) {
    const v6 = parseIpv6(host.slice(1, -1));
    return v6 === undefined || !isPublicIpv6(v6);
  }
  return false;
}

function parseIpv4(host: string): number[] | undefined {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return undefined;
  const octets = match.slice(1).map(Number);
  return octets.every((octet) => octet <= 255) ? octets : undefined;
}

function isPublicIpv4([a, b, c]: number[]): boolean {
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b! >= 64 && b! < 128) ||
    (a === 169 && b === 254) ||
    (a === 172 && b! >= 16 && b! < 32) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a! >= 224
  );
}

function parseIpv6(text: string): number[] | undefined {
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const words = (part: string) => (part === "" ? [] : part.split(":"));
  const head = words(halves[0]!);
  const tail = halves.length === 2 ? words(halves[1]!) : [];
  const parsed = [...head, ...tail].map((word) =>
    /^[0-9a-f]{1,4}$/.test(word) ? parseInt(word, 16) : Number.NaN,
  );
  if (parsed.some(Number.isNaN)) return undefined;
  const missing = 8 - parsed.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return undefined;
  return [
    ...parsed.slice(0, head.length),
    ...Array<number>(halves.length === 2 ? missing : 0).fill(0),
    ...parsed.slice(head.length),
  ];
}

function isPublicIpv6(segments: number[]): boolean {
  const [s0, s1, s2, s3, s4, s5, s6, s7] = segments as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const embedded = (high: number, low: number) => [
    high >> 8,
    high & 0xff,
    low >> 8,
    low & 0xff,
  ];
  if (
    s0 === 0 &&
    s1 === 0 &&
    s2 === 0 &&
    s3 === 0 &&
    s4 === 0 &&
    s5 === 0xffff
  ) {
    return isPublicIpv4(embedded(s6, s7));
  }
  if (
    s0 === 0x0064 &&
    s1 === 0xff9b &&
    s2 === 0 &&
    s3 === 0 &&
    s4 === 0 &&
    s5 === 0
  ) {
    return isPublicIpv4(embedded(s6, s7));
  }
  const globalUnicast = (s0 & 0xe000) === 0x2000;
  return (
    globalUnicast &&
    s0 !== 0x2002 &&
    !(s0 === 0x2001 && (s1 < 0x0200 || s1 === 0x0db8)) &&
    !(s0 === 0x3fff && s1 < 0x1000)
  );
}
