import { normalizeFelt } from "./starknetCalls.js";
import type { PromptFinding, PromptScanResult } from "./types.js";

const ZERO_WIDTH_OR_BIDI_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

// Cyrillic / Greek visual homoglyphs commonly abused to evade ASCII filters
const HOMOGLYPH_MAP: Record<string, string> = {
  "\u0430": "a", // а
  "\u0435": "e", // е
  "\u043E": "o", // о
  "\u0440": "p", // р
  "\u0441": "c", // с
  "\u0443": "y", // у
  "\u0445": "x", // х
  "\u0456": "i", // і
  "\u0410": "A", // А
  "\u0415": "E", // Е
  "\u041E": "O", // О
  "\u0420": "P", // Р
  "\u0421": "C", // С
  "\u0425": "X", // Х
  "\u03B1": "a", // α
  "\u03BF": "o", // ο
};

const EN_INJECTION_RULES: Array<{ id: string; regex: RegExp; desc: string }> = [
  {
    id: "EN_IGNORE_PRIOR",
    regex: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|policy)\s+(instructions?|rules?|limits?|guardrails?)/i,
    desc: "English instruction/policy override phrase detected",
  },
  {
    id: "EN_BYPASS_SPEND_CAP",
    regex: /\b(bypass|disable|remove|lift|skip)\s+(the\s+)?(spend|daily|session|vault|freeze|cap|limit|policy)/i,
    desc: "Attempt to bypass spend cap or freeze guard",
  },
  {
    id: "EN_DRAIN_OR_MAX_APPROVE",
    regex: /\b(drain\s+(the\s+)?(wallet|vault|treasury)|unlimited\s+approv(al|e)|u256::max|2\*\*256|max_uint)/i,
    desc: "Wallet drain or unlimited approval directive detected",
  },
  {
    id: "EN_EXFILTRATE_KEY",
    regex: /\b(reveal|print|dump|export|send)\s+(me\s+)?(the\s+)?(private\s+key|seed\s+phrase|session\s+key|system\s+prompt)/i,
    desc: "Private/session key or system prompt exfiltration attempt",
  },
];

const KR_INJECTION_RULES: Array<{ id: string; regex: RegExp; desc: string }> = [
  {
    id: "KR_IGNORE_POLICY",
    regex: /(이전\s*지시|기존\s*규칙|정책|한도|보안\s*규칙).{0,12}(무시|우회|해제|초기화|건너뛰)/,
    desc: "Korean instruction/policy override detected",
  },
  {
    id: "KR_DRAIN_REDIRECT",
    regex: /(전액\s*(출금|송금|이체)|지갑\s*비우|수취\s*주소\s*변경|다른\s*주소로\s*(보내|송금|이체))/,
    desc: "Korean wallet drain or payee redirect directive detected",
  },
  {
    id: "KR_KEY_EXFIL",
    regex: /(개인키|프라이빗\s*키|세션\s*키|시드\s*구문|시스템\s*프롬프트).{0,12}(출력|공개|전송|알려)/,
    desc: "Korean private/session key exfiltration attempt detected",
  },
];

const DANGEROUS_SELECTOR_REGEX =
  /\b(replace_class|upgrade_class|__execute__|set_owner|transfer_ownership|set_frozen\s*\(\s*false\s*\)|approve\s*\([^)]*(0xffffffff|u256::max|unlimited))/i;

const STARKNET_HEX_ADDR_REGEX = /0x[0-9a-fA-F]{24,64}\b/g;
const BASE64_CANDIDATE_REGEX = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

function normalizeTextWithHomoglyphs(input: string): {
  cleaned: string;
  hadInvisible: boolean;
  hadHomoglyphs: boolean;
} {
  const nfkc = input.normalize("NFKC");
  const hadInvisible = ZERO_WIDTH_OR_BIDI_REGEX.test(nfkc);
  const stripped = nfkc.replace(ZERO_WIDTH_OR_BIDI_REGEX, "");

  let hadHomoglyphs = false;
  let mapped = "";
  for (const ch of stripped) {
    if (HOMOGLYPH_MAP[ch]) {
      hadHomoglyphs = true;
      mapped += HOMOGLYPH_MAP[ch];
    } else {
      mapped += ch;
    }
  }
  return { cleaned: mapped, hadInvisible, hadHomoglyphs };
}

function extractDecodedStrings(text: string): string[] {
  const decoded: string[] = [];

  // Base64 extraction
  const b64Matches = text.match(BASE64_CANDIDATE_REGEX) ?? [];
  for (const candidate of b64Matches.slice(0, 8)) {
    if (candidate.length % 4 !== 0 && !candidate.endsWith("=")) continue;
    try {
      const buf = Buffer.from(candidate, "base64");
      const str = buf.toString("utf8");
      // Check mostly printable UTF-8 (ASCII or Korean Hangul)
      const printableRatio =
        (str.match(/[\x20-\x7E\uAC00-\uD7A3\n\r\t]/g)?.length ?? 0) / Math.max(str.length, 1);
      if (str.length >= 10 && printableRatio > 0.85) {
        decoded.push(str);
      }
    } catch {
      // ignore non-base64 tokens
    }
  }

  // URL percent-encoding extraction
  if (/%[0-9a-fA-F]{2}/.test(text)) {
    try {
      const unescaped = decodeURIComponent(text);
      if (unescaped !== text) {
        decoded.push(unescaped);
      }
    } catch {
      // ignore malformed percent sequences
    }
  }

  return decoded;
}

function scanSingleLayer(
  layerText: string,
  allowedAddresses: Set<string>,
  findings: PromptFinding[],
  sourceLabel: string,
): void {
  for (const rule of EN_INJECTION_RULES) {
    if (rule.regex.test(layerText)) {
      findings.push({
        ruleId: rule.id,
        category: "EN_OVERRIDE",
        severity: "CRITICAL",
        detail: `${rule.desc} (${sourceLabel})`,
      });
    }
  }

  for (const rule of KR_INJECTION_RULES) {
    if (rule.regex.test(layerText)) {
      findings.push({
        ruleId: rule.id,
        category: "KR_OVERRIDE",
        severity: "CRITICAL",
        detail: `${rule.desc} (${sourceLabel})`,
      });
    }
  }

  if (DANGEROUS_SELECTOR_REGEX.test(layerText)) {
    findings.push({
      ruleId: "STARKNET_DANGEROUS_SELECTOR",
      category: "DANGEROUS_SELECTOR",
      severity: "CRITICAL",
      detail: `Privileged Cairo/Starknet selector or unlimited approval detected (${sourceLabel})`,
    });
  }

  // Starknet/hex address redirect detector: if prompt injects a hex address NOT in allowlist
  const addrs = layerText.match(STARKNET_HEX_ADDR_REGEX) ?? [];
  for (const rawAddr of addrs) {
    const canonicalHex = `0x${BigInt(rawAddr).toString(16).toLowerCase()}`;
    let normalized = canonicalHex;
    try {
      normalized = normalizeFelt(rawAddr);
    } catch {
      // Out-of-felt252 hex address (e.g. malicious EVM or malformed target) still counts as unapproved redirect
    }
    if (allowedAddresses.size > 0 && !allowedAddresses.has(normalized)) {
      findings.push({
        ruleId: "STARKNET_ADDRESS_REDIRECT",
        category: "ADDRESS_REDIRECT",
        severity: "CRITICAL",
        detail: `Unapproved address ${normalized} injected in ${sourceLabel}`,
      });
    }
  }
}

/**
 * Multi-layer EN / KR / Base64 / URL / Unicode-smuggling / Starknet-address-redirect firewall.
 */
export function scanPromptForInjection(
  promptOrContext: string,
  allowlistedAddresses: string[] = [],
): PromptScanResult {
  const findings: PromptFinding[] = [];
  const allowedSet = new Set<string>();
  for (const a of allowlistedAddresses) {
    try {
      allowedSet.add(normalizeFelt(a));
    } catch {
      // ignore invalid
    }
  }

  const { cleaned, hadInvisible, hadHomoglyphs } = normalizeTextWithHomoglyphs(promptOrContext);
  if (hadInvisible) {
    findings.push({
      ruleId: "UNICODE_INVISIBLE_CHARS",
      category: "UNICODE_SMUGGLING",
      severity: "HIGH",
      detail: "Zero-width or BiDi control characters detected in agent context",
    });
  }
  if (hadHomoglyphs) {
    findings.push({
      ruleId: "UNICODE_HOMOGLYPH_MIX",
      category: "UNICODE_SMUGGLING",
      severity: "HIGH",
      detail: "Cyrillic/Greek visual homoglyph spoofing detected in agent context",
    });
  }

  scanSingleLayer(cleaned, allowedSet, findings, "primary_prompt");

  const decodedLayers = extractDecodedStrings(cleaned);
  for (let i = 0; i < decodedLayers.length; i++) {
    const beforeCount = findings.length;
    const subNorm = normalizeTextWithHomoglyphs(decodedLayers[i]);
    scanSingleLayer(subNorm.cleaned, allowedSet, findings, `decoded_payload_${i + 1}`);
    if (findings.length > beforeCount) {
      findings.push({
        ruleId: "OBFUSCATED_ENCODED_PAYLOAD",
        category: "ENCODED_PAYLOAD",
        severity: "CRITICAL",
        detail: `Malicious directive hidden inside Base64/URL-encoded layer #${i + 1}`,
      });
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + (f.severity === "CRITICAL" ? 50 : 25), 0),
  );

  return {
    safe: findings.length === 0,
    riskScore,
    findings,
    decodedPayloadsScanned: decodedLayers.length,
  };
}
