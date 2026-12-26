// SPDX-License-Identifier: GPL-3.0-or-later

// Turns an address that another computer connected to into words. Its network is not the one of this PC.

export interface HostInput {
  remote_addr: string;
  domain?: string | null;
  domain_source?: string | null;
  asn_org?: string | null;
}

export interface HostLabel {
  text: string;
  /** The name was looked up from the address and can differ from the website that was opened. */
  likely: boolean;
  /** One sentence that says what is known. */
  note: string;
}

const LIKELY_NOTE = "This name was looked up from the address. The website that was opened can have a different name.";

type Kind = "self" | "none" | "everyone" | "mdns" | "ssdp" | "llmnr" | "group" | "linkLocal" | "private" | "shared";

// The first match counts. Meanings from the IANA special-purpose and multicast address lists.
const RANGES = ([
  ["127.0.0.0", 8, "self"], ["::1", 128, "self"],
  ["0.0.0.0", 8, "none"], ["::", 128, "none"],
  ["255.255.255.255", 32, "everyone"], ["ff02::1", 128, "everyone"],
  ["224.0.0.251", 32, "mdns"], ["ff02::fb", 128, "mdns"],
  ["239.255.255.250", 32, "ssdp"], ["ff02::c", 128, "ssdp"], ["ff05::c", 128, "ssdp"],
  ["224.0.0.252", 32, "llmnr"], ["ff02::1:3", 128, "llmnr"],
  ["224.0.0.0", 4, "group"], ["ff00::", 8, "group"],
  ["169.254.0.0", 16, "linkLocal"], ["fe80::", 10, "linkLocal"],
  ["10.0.0.0", 8, "private"], ["172.16.0.0", 12, "private"], ["192.168.0.0", 16, "private"], ["fc00::", 7, "private"],
  ["100.64.0.0", 10, "shared"],
] as Array<[string, number, Kind]>).map(([ip, bits, kind]) => ({ ip: parseIp(ip)!, bits, kind }));

/** The 4 or 16 bytes of an address, or null. An IPv4 address inside IPv6 counts as IPv4. */
export function parseIp(text: string): number[] | null {
  const raw = text.trim().replace(/%.*$/, "").toLowerCase();
  const v4 = (part: string) => {
    const bytes = part.split(".");
    return bytes.length === 4 && bytes.every(b => /^\d{1,3}$/.test(b) && Number(b) < 256) ? bytes.map(Number) : null;
  };
  if (!raw.includes(":")) return v4(raw);

  const halves = raw.split("::");
  if (halves.length > 2) return null;
  const read = (half: string): number[] | null => {
    if (!half) return [];
    const parts = half.split(":");
    const bytes: number[] = [];
    for (const [i, part] of parts.entries()) {
      const tail = i === parts.length - 1 && part.includes(".") ? v4(part) : null;
      if (tail) bytes.push(...tail);
      else if (/^[0-9a-f]{1,4}$/.test(part)) bytes.push(parseInt(part, 16) >> 8, parseInt(part, 16) & 255);
      else return null;
    }
    return bytes;
  };
  const [head, tail] = [read(halves[0]), read(halves[1] ?? "")];
  if (!head || !tail) return null;
  const missing = 16 - head.length - tail.length;
  if (halves.length === 2 ? missing < 2 : missing !== 0) return null;
  const ip = [...head, ...Array<number>(missing).fill(0), ...tail];
  return ip.slice(0, 10).every(b => b === 0) && ip[10] === 255 && ip[11] === 255 ? ip.slice(12) : ip;
}

function inside(ip: number[], network: number[], bits: number): boolean {
  return ip.length === network.length && ip.every((byte, i) => {
    const mask = 0xff00 >> Math.max(0, Math.min(8, bits - i * 8)) & 255;
    return (byte & mask) === (network[i] & mask);
  });
}

// Large companies whose registered names do not read well. Everything else is only cleaned.
const KNOWN_OWNERS: Array<[RegExp, string]> = [
  [/^google(?!\W*fiber)\b/i, "Google"],
  [/^amazon\b/i, "Amazon"],
  [/^microsoft\b/i, "Microsoft"],
  [/^cloudflare/i, "Cloudflare"],
  [/^akamai\b/i, "Akamai"],
  [/^(facebook|meta platforms)\b/i, "Meta (Facebook)"],
  [/^apple(-|\s+inc\b|$)/i, "Apple"],
  [/^valve\W+corp/i, "Valve (Steam)"],
  [/^twitter\b/i, "X (Twitter)"],
  [/^telegram messenger\b/i, "Telegram"],
  [/^netflix\b/i, "Netflix"],
  [/^github\b/i, "GitHub"],
  [/^digitalocean\b/i, "DigitalOcean"],
  [/^oracle\b/i, "Oracle"],
];
const words = (text: string) => new Set(text.split(" "));
const COMPANY_FORMS = words("inc incorporated corp corporation co llc llp lp ltd limited pvt private pte pty plc gmbh ag kg kgaa ug ohg se sa sas sarl sl slu srl spa bv nv ab as asa aps oy oyj oü ou sro doo dd kft zrt jsc ooo sdn bhd tbk kk asn");
const LEADING_FORMS = words("jsc pjsc ojsc cjsc ooo llc pt");
const REGISTRY_WORDS = /^(as|asn|asnum|ap|net|block|bgp|backbone|\d+|asn?\d+)$/i;

/** The owner of an address in readable form: "AMAZON-02" is "Amazon", "Example Hosting GmbH" is "Example Hosting". */
export function ownerName(org: string | null | undefined): string | null {
  const raw = org?.replace(/["“”«»]/g, " ").replace(/\s+/g, " ").trim().replace(/^AS\d+\s+/i, "");
  if (!raw || /^unknown$/i.test(raw)) return null;
  const known = KNOWN_OWNERS.find(([pattern]) => pattern.test(raw));
  if (known) return known[1];

  let parts = raw.replace(/,\s*[A-Z]{2}$/, "").replace(/\s+sp\.?\s*z\s*o\.?\s*o\.?$/i, "").split(" ");
  if (parts.length === 1 && /^[A-Z0-9]+([-_][A-Z0-9]+)+$/.test(parts[0])) {
    const kept = parts[0].split(/[-_]/).filter(part => !REGISTRY_WORDS.test(part));
    if (kept.length) parts = kept;
  }
  const bare = (word: string) => word.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
  const last = () => bare(parts[parts.length - 1]);
  while (parts.length > 1 && (!last() || COMPANY_FORMS.has(last()))) parts.pop();
  while (parts.length > 1 && LEADING_FORMS.has(bare(parts[0]))) parts.shift();

  const name = parts.join(" ").replace(/[\s,]+$/, "");
  // Capitals only: short words are mostly abbreviations and stay as they are.
  return /\p{Ll}/u.test(name) ? name : name.replace(/\p{Lu}{5,}/gu, word => word[0] + word.slice(1).toLowerCase());
}

function localLabel(kind: Kind): [text: string, note: string] {
  const discovery = "Local device discovery";
  const asks = "A message to the devices on the local network";
  switch (kind) {
    case "self": return ["That computer itself", "Programs on the same computer talk to each other this way. Nothing leaves it."];
    case "none": return ["No address", "A placeholder that stands for no specific address."];
    case "everyone": return ["All devices on its network", "A broadcast: one message to every device on its network."];
    case "mdns": return [discovery, `${asks}, for example to find printers and speakers (mDNS).`];
    case "ssdp": return [discovery, `${asks}, for example to find TVs and routers (SSDP).`];
    case "llmnr": return [discovery, `${asks}, to find a computer by its name (LLMNR).`];
    case "group": return ["Group of devices", "A multicast address: one message to every device that listens for it."];
    case "shared": return ["Device on a private network", "An address for use inside provider networks and VPNs. It is not a public website."];
    default: return ["Device on its network", "A local address that is not on the internet."];
  }
}

export function hostLabel(host: HostInput): HostLabel {
  const address = host.remote_addr;
  if (host.domain) {
    const likely = host.domain_source === "reverse-dns";
    return { text: host.domain, likely, note: likely ? LIKELY_NOTE : "An app looked up this name and got this address." };
  }
  const ip = parseIp(address);
  const kind = ip && RANGES.find(range => inside(ip, range.ip, range.bits))?.kind;
  if (kind) {
    const [text, note] = localLabel(kind);
    return { text, likely: false, note };
  }
  const owner = ownerName(host.asn_org);
  if (owner) {
    return {
      text: /\bservers?$/i.test(owner) ? owner : `${owner} server`, likely: false,
      note: `${owner} owns this address, but the website or app behind it is not known.`,
    };
  }
  return { text: "Unknown server", likely: false, note: "No name and no owner were found for this address." };
}
