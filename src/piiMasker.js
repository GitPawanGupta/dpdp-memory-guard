/**
 * Indian PII & Multi-Subject Contextual Identifier Masker
 * Supports reversible vault tokenization (for authorized product context)
 * and irreversible redaction (for analytics & quarantined security logs).
 */

const PATTERNS = [
  {
    type: 'AADHAAR',
    regex: /\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b/g
  },
  {
    type: 'PAN',
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g
  },
  {
    type: 'PHONE',
    regex: /(?:\+91[\s-]?)?\b[6-9][0-9]{9}\b/g
  },
  {
    type: 'EMAIL',
    regex: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g
  },
  {
    type: 'UPI_ID',
    regex: /\b[a-zA-Z0-9._-]{2,}@(?:okicici|okaxis|oksbi|okhdfcbank|ybl|ibl|axl|paytm|upi)\b/gi
  }
];

function shortHash(input) {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

export class PIIVault {
  constructor() {
    // Map<subjectId, { keyVersion: number, active: boolean, tokens: Map<token, {type, value}> }>
    this.subjectVaults = new Map();
  }

  ensureSubjectVault(subjectId) {
    if (!this.subjectVaults.has(subjectId)) {
      this.subjectVaults.set(subjectId, {
        keyId: `key_${subjectId}_${shortHash(subjectId + Date.now())}`,
        active: true,
        tokens: new Map()
      });
    }
    return this.subjectVaults.get(subjectId);
  }

  storeToken(subjectId, type, rawValue) {
    const vault = this.ensureSubjectVault(subjectId);
    const token = `<PII:${type}:tok_${shortHash(`${subjectId}:${type}:${rawValue}`)}>`;
    vault.tokens.set(token, { type, value: rawValue });
    return token;
  }

  detokenize(subjectId, text) {
    const vault = this.subjectVaults.get(subjectId);
    if (!vault || !vault.active) {
      return text;
    }
    let output = text;
    for (const [token, entry] of vault.tokens.entries()) {
      output = output.split(token).join(entry.value);
    }
    return output;
  }

  destroySubjectKey(subjectId) {
    const vault = this.subjectVaults.get(subjectId);
    if (!vault) {
      return { destroyed: false, tokenCount: 0 };
    }
    const tokenCount = vault.tokens.size;
    vault.tokens.clear();
    vault.active = false;
    return { destroyed: true, keyId: vault.keyId, tokenCount };
  }
}

/**
 * Extracts explicit third-party subject references like `ref:@rahul_sharma` or `customer:priya_verma`
 * so multi-subject artifacts (e.g. pasted support tickets) track every identifiable person.
 */
export function extractReferencedSubjects(text, primarySubjectId) {
  const subjects = new Set([primarySubjectId]);
  const mentionRegex = /\b(?:ref|customer|subject|user):([a-zA-Z0-9_-]{2,40})\b/gi;
  let match;
  while ((match = mentionRegex.exec(text)) !== null) {
    subjects.add(match[1].toLowerCase());
  }
  return Array.from(subjects);
}

/**
 * Masks PII in `text`.
 * - `mode: 'vault'` replaces PII with per-subject reversible tokens.
 * - `mode: 'redact'` replaces PII with irreversible placeholders for logs/telemetry.
 */
export function maskPII(text, { subjectId = 'anonymous', vault = null, mode = 'vault' } = {}) {
  if (!text || typeof text !== 'string') {
    return { maskedText: '', redactedLogText: '', findings: [], subjectIds: [subjectId] };
  }

  const findings = [];
  let maskedText = text;
  let redactedLogText = text;

  for (const { type, regex } of PATTERNS) {
    const freshRegex = new RegExp(regex.source, regex.flags);
    maskedText = maskedText.replace(freshRegex, (matched) => {
      findings.push({ type, preview: `${matched.slice(0, 2)}***${matched.slice(-2)}` });
      if (mode === 'vault' && vault) {
        return vault.storeToken(subjectId, type, matched);
      }
      return `[REDACTED:${type}]`;
    });

    const logRegex = new RegExp(regex.source, regex.flags);
    redactedLogText = redactedLogText.replace(logRegex, `[REDACTED:${type}]`);
  }

  const subjectIds = extractReferencedSubjects(text, subjectId);
  return {
    maskedText,
    redactedLogText,
    findings,
    subjectIds
  };
}
