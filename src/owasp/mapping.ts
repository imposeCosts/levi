/**
 * Best-effort mapping of findings to OWASP Top 10:2025 categories and
 * OWASP ASVS 5.0 chapters. Mapping is at category/chapter level only:
 * levi never invents requirement numbers. Check the official documents
 * when an exact requirement matters.
 */

export const TOP10_2025: Record<string, string> = {
  A01: "Broken Access Control",
  A02: "Security Misconfiguration",
  A03: "Software Supply Chain Failures",
  A04: "Cryptographic Failures",
  A05: "Injection",
  A06: "Insecure Design",
  A07: "Authentication Failures",
  A08: "Software or Data Integrity Failures",
  A09: "Security Logging and Alerting Failures",
  A10: "Mishandling of Exceptional Conditions",
};

export const ASVS5_CHAPTERS: Record<string, string> = {
  V1: "Encoding and Sanitization",
  V2: "Validation and Business Logic",
  V3: "Web Frontend Security",
  V4: "API and Web Service",
  V5: "File Handling",
  V6: "Authentication",
  V7: "Session Management",
  V8: "Authorization",
  V9: "Self-contained Tokens",
  V10: "OAuth and OIDC",
  V11: "Cryptography",
  V12: "Secure Communication",
  V13: "Configuration",
  V14: "Data Protection",
  V15: "Secure Coding and Architecture",
  V16: "Security Logging and Error Handling",
  V17: "WebRTC",
};

/** 2021 category -> 2025 category, for rule packs that still tag 2021 ids. */
const TOP10_2021_TO_2025: Record<string, string> = {
  A01: "A01",
  A02: "A04",
  A03: "A05",
  A04: "A06",
  A05: "A02",
  A06: "A03",
  A07: "A07",
  A08: "A08",
  A09: "A09",
  A10: "A01", // SSRF was folded into Broken Access Control
};

interface CweMap {
  top10: string;
  asvs: string[];
}

const CWE: Record<string, CweMap> = {
  // Injection
  "79": { top10: "A05", asvs: ["V1", "V3"] },
  "89": { top10: "A05", asvs: ["V1"] },
  "77": { top10: "A05", asvs: ["V1"] },
  "78": { top10: "A05", asvs: ["V1"] },
  "94": { top10: "A05", asvs: ["V1", "V15"] },
  "95": { top10: "A05", asvs: ["V1", "V15"] },
  "90": { top10: "A05", asvs: ["V1"] },
  "91": { top10: "A05", asvs: ["V1"] },
  "643": { top10: "A05", asvs: ["V1"] },
  "917": { top10: "A05", asvs: ["V1"] },
  "1336": { top10: "A05", asvs: ["V1"] },
  "113": { top10: "A05", asvs: ["V1", "V4"] },
  "116": { top10: "A05", asvs: ["V1"] },
  "74": { top10: "A05", asvs: ["V1"] },
  "20": { top10: "A05", asvs: ["V2"] },
  // Access control
  "22": { top10: "A01", asvs: ["V5", "V8"] },
  "23": { top10: "A01", asvs: ["V5"] },
  "35": { top10: "A01", asvs: ["V5"] },
  "59": { top10: "A01", asvs: ["V5"] },
  "200": { top10: "A01", asvs: ["V14", "V8"] },
  "201": { top10: "A01", asvs: ["V14"] },
  "284": { top10: "A01", asvs: ["V8"] },
  "285": { top10: "A01", asvs: ["V8"] },
  "639": { top10: "A01", asvs: ["V8"] },
  "862": { top10: "A01", asvs: ["V8"] },
  "863": { top10: "A01", asvs: ["V8"] },
  "352": { top10: "A01", asvs: ["V3", "V7"] },
  "601": { top10: "A01", asvs: ["V3", "V10"] },
  "918": { top10: "A01", asvs: ["V4", "V13"] },
  "1275": { top10: "A01", asvs: ["V3", "V7"] },
  "425": { top10: "A01", asvs: ["V8"] },
  "377": { top10: "A01", asvs: ["V5"] },
  // Misconfiguration
  "16": { top10: "A02", asvs: ["V13"] },
  "611": { top10: "A02", asvs: ["V1", "V5"] },
  "776": { top10: "A02", asvs: ["V1"] },
  "942": { top10: "A02", asvs: ["V3", "V4"] },
  "1004": { top10: "A02", asvs: ["V3", "V7"] },
  "614": { top10: "A02", asvs: ["V3", "V7"] },
  "693": { top10: "A02", asvs: ["V3"] },
  "1021": { top10: "A02", asvs: ["V3"] },
  "489": { top10: "A02", asvs: ["V13"] },
  "215": { top10: "A02", asvs: ["V13"] },
  "250": { top10: "A02", asvs: ["V13"] },
  "732": { top10: "A02", asvs: ["V13"] },
  "276": { top10: "A02", asvs: ["V13"] },
  // Supply chain
  "1104": { top10: "A03", asvs: ["V15"] },
  "1395": { top10: "A03", asvs: ["V15"] },
  "1357": { top10: "A03", asvs: ["V15"] },
  "829": { top10: "A03", asvs: ["V15", "V3"] },
  "506": { top10: "A03", asvs: ["V15"] },
  // Crypto
  "259": { top10: "A04", asvs: ["V11", "V13"] },
  "261": { top10: "A04", asvs: ["V11"] },
  "295": { top10: "A04", asvs: ["V12"] },
  "297": { top10: "A04", asvs: ["V12"] },
  "319": { top10: "A04", asvs: ["V12"] },
  "321": { top10: "A04", asvs: ["V11", "V13"] },
  "326": { top10: "A04", asvs: ["V11"] },
  "327": { top10: "A04", asvs: ["V11"] },
  "328": { top10: "A04", asvs: ["V11"] },
  "329": { top10: "A04", asvs: ["V11"] },
  "330": { top10: "A04", asvs: ["V11"] },
  "331": { top10: "A04", asvs: ["V11"] },
  "338": { top10: "A04", asvs: ["V11"] },
  "347": { top10: "A04", asvs: ["V9", "V11"] },
  "759": { top10: "A04", asvs: ["V6", "V11"] },
  "760": { top10: "A04", asvs: ["V6", "V11"] },
  "916": { top10: "A04", asvs: ["V6", "V11"] },
  "311": { top10: "A04", asvs: ["V14"] },
  "312": { top10: "A04", asvs: ["V14"] },
  "798": { top10: "A04", asvs: ["V13", "V14"] },
  "522": { top10: "A04", asvs: ["V6", "V14"] },
  // Insecure design
  "209": { top10: "A10", asvs: ["V16"] },
  "256": { top10: "A06", asvs: ["V14"] },
  "434": { top10: "A06", asvs: ["V5"] },
  "840": { top10: "A06", asvs: ["V2"] },
  "841": { top10: "A06", asvs: ["V2"] },
  "915": { top10: "A06", asvs: ["V2", "V15"] },
  "1321": { top10: "A06", asvs: ["V15"] },
  "362": { top10: "A06", asvs: ["V15"] },
  "367": { top10: "A06", asvs: ["V15"] },
  "1333": { top10: "A06", asvs: ["V2", "V15"] },
  "400": { top10: "A06", asvs: ["V2"] },
  "770": { top10: "A06", asvs: ["V2"] },
  // Authentication
  "287": { top10: "A07", asvs: ["V6"] },
  "290": { top10: "A07", asvs: ["V6"] },
  "294": { top10: "A07", asvs: ["V6"] },
  "307": { top10: "A07", asvs: ["V6"] },
  "384": { top10: "A07", asvs: ["V7"] },
  "521": { top10: "A07", asvs: ["V6"] },
  "613": { top10: "A07", asvs: ["V7"] },
  "620": { top10: "A07", asvs: ["V6"] },
  "640": { top10: "A07", asvs: ["V6"] },
  "1390": { top10: "A07", asvs: ["V6"] },
  "1391": { top10: "A07", asvs: ["V6"] },
  // Integrity
  "345": { top10: "A08", asvs: ["V9", "V15"] },
  "353": { top10: "A08", asvs: ["V15"] },
  "426": { top10: "A08", asvs: ["V15"] },
  "494": { top10: "A08", asvs: ["V15"] },
  "502": { top10: "A08", asvs: ["V1", "V15"] },
  "565": { top10: "A08", asvs: ["V3", "V7"] },
  "784": { top10: "A08", asvs: ["V3"] },
  // Logging
  "117": { top10: "A09", asvs: ["V16"] },
  "223": { top10: "A09", asvs: ["V16"] },
  "532": { top10: "A09", asvs: ["V16", "V14"] },
  "778": { top10: "A09", asvs: ["V16"] },
  // Exceptional conditions
  "248": { top10: "A10", asvs: ["V16"] },
  "252": { top10: "A10", asvs: ["V16", "V15"] },
  "390": { top10: "A10", asvs: ["V16"] },
  "391": { top10: "A10", asvs: ["V16"] },
  "396": { top10: "A10", asvs: ["V16"] },
  "397": { top10: "A10", asvs: ["V16"] },
  "460": { top10: "A10", asvs: ["V16"] },
  "476": { top10: "A10", asvs: ["V15"] },
  "636": { top10: "A10", asvs: ["V15", "V8"] },
  "703": { top10: "A10", asvs: ["V16"] },
  "754": { top10: "A10", asvs: ["V16"] },
  "755": { top10: "A10", asvs: ["V16"] },
};

/** "CWE-89: Improper..." / "cwe-89" / "89" -> "89" */
export function normalizeCwe(raw: string): string | null {
  const m = /(?:cwe[-_ ]?)?(\d{1,5})/i.exec(raw);
  return m?.[1] ?? null;
}

/** "A03:2021 - Injection" -> "A05" (2025 id). "A05:2025" -> "A05". */
export function normalizeTop10(raw: string): string | null {
  const m = /\b(A\d{2})(?::(\d{4}))?/i.exec(raw);
  if (!m?.[1]) return null;
  const id = m[1].toUpperCase();
  if (m[2] === "2017") return null; // categories changed too much to map safely
  if (m[2] === "2021") return TOP10_2021_TO_2025[id] ?? null;
  return TOP10_2025[id] ? id : null;
}

export interface OwaspTags {
  owaspTop10: string[];
  asvs: string[];
}

export function mapOwasp(cwes: string[], ruleTop10: string[] = [], kind: "code" | "dependency" | "secret" | "config" = "code"): OwaspTags {
  const top = new Set<string>();
  const asvs = new Set<string>();
  for (const t of ruleTop10) {
    const id = normalizeTop10(t);
    if (id) top.add(id);
  }
  for (const c of cwes) {
    const id = normalizeCwe(c);
    const hit = id ? CWE[id] : undefined;
    if (hit) {
      top.add(hit.top10);
      hit.asvs.forEach((v) => asvs.add(v));
    }
  }
  if (kind === "dependency") {
    top.add("A03");
    asvs.add("V15");
  }
  if (kind === "secret") {
    top.add("A04");
    asvs.add("V13");
    asvs.add("V14");
  }
  if (kind === "config" && top.size === 0) {
    top.add("A02");
    asvs.add("V13");
  }
  const byNum = (a: string, b: string) => Number(a.slice(1)) - Number(b.slice(1));
  return { owaspTop10: [...top].sort(byNum), asvs: [...asvs].sort(byNum) };
}

export function top10Label(id: string): string {
  return `${id}:2025 ${TOP10_2025[id] ?? "?"}`;
}

export function asvsLabel(id: string): string {
  return `${id} ${ASVS5_CHAPTERS[id] ?? "?"}`;
}
