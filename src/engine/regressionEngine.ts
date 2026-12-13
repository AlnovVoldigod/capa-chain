import { hashText } from './cryptoSeal';
import type {
  CapaRecord,
  ChainVerificationResult,
  InvariantViolation,
  LineageNode,
  ProductionLineConfidence,
  RegressionAlert,
  SafetyInvariant,
  Severity,
  SopBinding,
} from './types';
import { LINEAGE_STAGES } from './types';

export const MAX_SOP_TEXT_LENGTH = 50_000;
export const MAX_EXCERPT_LENGTH = 280;

const HTML_ENTITIES: Record<string, string> = {
  '&nbsp;': ' ',
  '&ndash;': '–',
  '&mdash;': '—',
  '&deg;': '°',
  '&amp;': '&',
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
  '&middot;': '·',
};

/**
 * Safely normalizes Confluence Storage HTML/XHTML or plain text into canonical text
 * without unbounded regex backtracking (linear-time O(n)).
 */
export function normalizeSopText(raw: string): string {
  const capped = raw.length > MAX_SOP_TEXT_LENGTH ? raw.slice(0, MAX_SOP_TEXT_LENGTH) : raw;
  // Strip HTML/XML tags using linear non-backtracking negated char class
  let text = capped.replace(/<[^>]{0,500}>/g, ' ');
  // Decode common named HTML entities and numeric entities
  text = text.replace(/&[a-zA-Z0-9#]{2,12};/g, (ent) => {
    const lower = ent.toLowerCase();
    if (HTML_ENTITIES[lower]) return HTML_ENTITIES[lower];
    if (lower.startsWith('&#x')) {
      const code = parseInt(lower.slice(3, -1), 16);
      return Number.isFinite(code) && code > 0 && code < 0x10ffff ? String.fromCodePoint(code) : ' ';
    }
    if (lower.startsWith('&#')) {
      const code = parseInt(lower.slice(2, -1), 10);
      return Number.isFinite(code) && code > 0 && code < 0x10ffff ? String.fromCodePoint(code) : ' ';
    }
    return ' ';
  });
  return text.normalize('NFC').replace(/\r\n/g, '\n').replace(/[ \t]+/g, ' ').trim();
}

const UNIVERSAL_BYPASS_PATTERNS: ReadonlyArray<string> = [
  'bypass permitted',
  'may bypass',
  'can be bypassed',
  'can bypass',
  'allowed to bypass',
  'may skip',
  'can skip',
  'skip when',
  'manual override allowed',
  'optional',
  'at operator discretion',
  'no longer required',
];

const WEAK_MODAL_PATTERNS: ReadonlyArray<{ pattern: RegExp; label: string }> = [
  { pattern: /\bany\s+(?:torque|temperature|interval|value)\s+(?:is\s+)?acceptable\b/i, label: 'unbounded numeric relaxation' },
  { pattern: /\b(?:legacy|old)\s+reference\b/i, label: 'downgraded to legacy reference' },
  { pattern: /\bmay\s+be\s+(?:tightened|held|verified|inspected)\b/i, label: 'MUST weakened to MAY' },
  { pattern: /\bshould\s+be\s+(?:tightened|held|verified|inspected)\b/i, label: 'MUST weakened to SHOULD' },
  { pattern: /\bshould\s+be\s+around\b/i, label: 'MUST weakened to approximate guidance' },
];

const NON_TEMPERATURE_PREFIXES = new Set([
  'class',
  'grade',
  'step',
  'type',
  'section',
  'appendix',
  'figure',
  'table',
  'rev',
  'revision',
  'category',
  'part',
  'batch',
  'line',
]);

/**
 * Linear-time O(n) numeric value extractor paired with units.
 * Bounded quantifiers strictly prevent ReDoS even on 200k+ adversarial strings.
 */
export function extractNumbers(rawText: string, unit: string): number[] {
  const text = normalizeSopText(rawText);
  const out: number[] = [];

  let unitRegexPart: string;
  switch (unit) {
    case 'Nm':
      unitRegexPart = '(?:n\\s?[·.]\\s?m|n\\s?m)';
      break;
    case 'C':
      unitRegexPart = '(?:°\\s?c|deg\\s?c|celsius|c)';
      break;
    case 'hours':
      unitRegexPart = '(?:hours|hour|hrs|hr|h)';
      break;
    case 'cycles':
      unitRegexPart = '(?:cycles|cycle)';
      break;
    case '%':
      unitRegexPart = '(?:%|percent)';
      break;
    default:
      unitRegexPart = unit.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  // Strictly bounded quantifiers: max 6 integer digits, max 4 decimals, max 2 spaces.
  // Negative lookahead (?![a-zA-Z-]) prevents matching "3 C-clamp" or "4 hr-shift".
  const re = new RegExp(
    `(\\d{1,6}(?:\\.\\d{1,4})?)(?:[ ]{0,2}(?:-|–|—|\\bto\\b)[ ]{0,2}(\\d{1,6}(?:\\.\\d{1,4})?))?[ ]{0,2}${unitRegexPart}(?![a-zA-Z-])`,
    'gi',
  );

  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const matchedUnitText = m[0].slice(m[1].length).trim().toLowerCase();
    // Guard against false positives like "Class 2 C." or "Step 3 C" when ° / celsius is omitted
    if (unit === 'C' && !matchedUnitText.includes('°') && !matchedUnitText.includes('celsius') && !matchedUnitText.includes('deg')) {
      const before = text.slice(Math.max(0, m.index - 24), m.index).trim();
      const prevWord = before.split(/\s+/).pop()?.replace(/[^a-zA-Z]/g, '').toLowerCase() ?? '';
      if (NON_TEMPERATURE_PREFIXES.has(prevWord)) continue;
      // Bare single letter "C" followed by "." at sentence end like "Class 2 C." also check next char
      const afterChar = text[m.index + m[0].length] ?? '';
      if (afterChar === '.' && prevWord.length > 0 && !/^(at|to|from|around|below|above|max|min|of|is|be|hold|cure|temp|temperature)$/.test(prevWord)) {
        continue;
      }
    }

    const v1 = parseFloat(m[1]);
    if (Number.isFinite(v1)) out.push(v1);
    if (m[2]) {
      const v2 = parseFloat(m[2]);
      if (Number.isFinite(v2)) out.push(v2);
    }
  }

  return out;
}

function excerptAround(text: string, needle: string | RegExp, radius = 60): string {
  const idx =
    typeof needle === 'string'
      ? text.toLowerCase().indexOf(needle.toLowerCase())
      : text.search(needle);
  if (idx < 0) return '(clause removed)';
  const start = Math.max(0, idx - radius);
  const raw = text.slice(start, Math.min(text.length, idx + radius * 2)).replace(/\s+/g, ' ').trim();
  return raw.length > MAX_EXCERPT_LENGTH ? `${raw.slice(0, MAX_EXCERPT_LENGTH)}…` : raw;
}

function checkInvariant(inv: SafetyInvariant, normalizedText: string): InvariantViolation | null {
  const base = {
    invariantId: inv.id,
    label: inv.label,
    severity: inv.severity,
    expectedClause: inv.expectedClause,
  };
  const lower = normalizedText.toLowerCase();

  if (inv.category === 'PROHIBITION') {
    if (inv.requiredPhrase && !lower.includes(inv.requiredPhrase.toLowerCase())) {
      return {
        ...base,
        observedExcerpt: '(mandatory safety clause removed)',
        reason: `Required phrase "${inv.requiredPhrase}" no longer present.`,
      };
    }
    const combinedForbidden = Array.from(
      new Set([...(inv.forbiddenPatterns ?? []), ...UNIVERSAL_BYPASS_PATTERNS]),
    );
    for (const f of combinedForbidden) {
      if (lower.includes(f.toLowerCase())) {
        return {
          ...base,
          observedExcerpt: excerptAround(normalizedText, f),
          reason: `Weakening or bypass wording "${f}" introduced.`,
        };
      }
    }
    return null;
  }

  const unit = inv.unit ?? '';
  const nums = extractNumbers(normalizedText, unit);
  if (nums.length === 0) {
    return {
      ...base,
      observedExcerpt: '(numeric limit removed)',
      reason: `No ${unit} limit found anymore.`,
    };
  }
  const min = inv.minValue ?? -Infinity;
  const max = inv.maxValue ?? Infinity;
  const bad = nums.find((n) => n < min || n > max);
  if (bad !== undefined) {
    return {
      ...base,
      observedExcerpt: excerptAround(normalizedText, String(bad)),
      reason: `Value ${bad} ${unit} is outside the locked range ${inv.minValue ?? '-∞'}–${inv.maxValue ?? '∞'} ${unit}.`,
    };
  }

  // Check for modal weakening even when numeric range was kept in text (e.g. "MAY be tightened to 42-48 Nm" or "legacy reference")
  for (const weak of WEAK_MODAL_PATTERNS) {
    if (weak.pattern.test(normalizedText)) {
      return {
        ...base,
        observedExcerpt: excerptAround(normalizedText, weak.pattern),
        reason: `Mandatory requirement weakened (${weak.label}).`,
      };
    }
  }

  return null;
}

export interface RegressionResult {
  updatedBinding: SopBinding;
  alert: RegressionAlert | null;
  severity: Severity;
}

export function evaluateSopRegression(
  binding: SopBinding,
  newText: string,
  simulatedDay = 0,
  now = new Date().toISOString(),
): RegressionResult {
  const normalized = normalizeSopText(newText);
  const violations = binding.invariants
    .map((inv) => checkInvariant(inv, normalized))
    .filter((v): v is InvariantViolation => v !== null);

  const currentHash = hashText(normalized);
  const updatedBinding: SopBinding = {
    ...binding,
    currentExcerpt:
      normalized.length > MAX_EXCERPT_LENGTH
        ? `${normalized.slice(0, MAX_EXCERPT_LENGTH)}…`
        : normalized,
    currentHash,
    lastCheckedAt: now,
  };

  if (violations.length === 0) return { updatedBinding, alert: null, severity: 'NOMINAL' };

  const severity: Severity = violations.some((v) => v.severity === 'CRITICAL') ? 'CRITICAL' : 'HIGH';
  const alert: RegressionAlert = {
    id: `REG-${currentHash.slice(0, 8)}`,
    detectedAt: now,
    simulatedDay,
    sopPageId: binding.pageId,
    sopPageTitle: binding.pageTitle,
    severity,
    violations,
    previousClause: violations.map((v) => v.expectedClause).join(' | '),
    modifiedClause: violations.map((v) => v.observedExcerpt).join(' | '),
    recommendedAction:
      'Freeze production line confidence, revert the SOP edit, and re-open the CAPA for re-verification.',
  };
  return { updatedBinding, alert, severity };
}

export function calculateLineConfidence(
  record: Pick<CapaRecord, 'nodes' | 'sopBinding' | 'regressionAlert'>,
  chain: ChainVerificationResult,
): ProductionLineConfidence {
  const rationale: string[] = [];
  const total = LINEAGE_STAGES.length;
  const completed = record.nodes.filter((n: LineageNode) => n.status === 'SEALED').length;
  let score = completed * 18;
  rationale.push(`+${completed * 18}: ${completed}/${total} CAPA stages sealed (18 pts each).`);
  if (record.sopBinding) {
    score += 10;
    rationale.push('+10: Confluence SOP bound to CAPA seal.');
  }

  let integrity: ProductionLineConfidence['integrityStatus'] =
    completed === total ? 'SEALED' : 'IN_PROGRESS';
  let level: Severity = 'NOMINAL';
  let violations = 0;

  if (record.regressionAlert) {
    violations = record.regressionAlert.violations.length;
    integrity = 'REGRESSION_DETECTED';
    if (record.regressionAlert.severity === 'CRITICAL') {
      score = Math.min(score - 60, 35);
      level = 'CRITICAL';
      rationale.push('-60 (cap 35): CRITICAL safety invariant regression in SOP.');
    } else {
      score = Math.min(score - 35, 60);
      level = 'HIGH';
      rationale.push('-35 (cap 60): HIGH safety invariant regression in SOP.');
    }
  }

  if (!chain.valid) {
    score = Math.min(score - 75, 20);
    integrity = 'TAMPERED';
    level = 'CRITICAL';
    rationale.push(`-75 (cap 20): ${chain.message}`);
  }

  score = Math.max(0, Math.min(100, score));
  if (level === 'NOMINAL' && score < 50 && completed > 0) level = 'HIGH';

  return {
    score,
    level,
    integrityStatus: integrity,
    completedStages: completed,
    totalStages: total,
    activeViolationsCount: violations,
    rationale,
  };
}
