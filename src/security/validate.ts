import { MAX_SOP_TEXT_LENGTH } from '../engine/regressionEngine';
import type { SafetyInvariant, ScenarioId } from '../engine/types';

export class ValidationError extends Error {
  readonly code = 'VALIDATION_ERROR' as const;
  constructor(message: string) {
    super(message);
    this.name = 'ValidationError';
  }
}

const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{0,19}-\d{1,8}$/;
const PAGE_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const ALLOWED_CATEGORIES = new Set(['TORQUE', 'TEMPERATURE', 'INTERVAL', 'PROHIBITION']);
const ALLOWED_SEVERITIES = new Set(['CRITICAL', 'HIGH']);
const ALLOWED_UNITS = new Set(['Nm', 'C', 'hours', 'cycles', '%']);
const ALLOWED_SCENARIOS = new Set<ScenarioId>(['BRAKE_CALIPER_TORQUE', 'EV_BATTERY_THERMAL']);

export function validateIssueKey(raw: unknown): string {
  if (typeof raw !== 'string') throw new ValidationError('issueKey must be a string.');
  const key = raw.trim().toUpperCase();
  if (!ISSUE_KEY_RE.test(key)) {
    throw new ValidationError('Invalid Jira issueKey format (expected e.g. CAPA-1).');
  }
  return key;
}

export function validatePageId(raw: unknown): string {
  if (typeof raw !== 'string') throw new ValidationError('pageId must be a string.');
  const id = raw.trim();
  if (!PAGE_ID_RE.test(id)) {
    throw new ValidationError('Invalid Confluence pageId format.');
  }
  return id;
}

export function validateShortText(raw: unknown, field: string, maxLen = 500, allowEmpty = false): string {
  if (typeof raw !== 'string') throw new ValidationError(`${field} must be a string.`);
  const trimmed = raw.trim();
  if (!allowEmpty && trimmed.length === 0) throw new ValidationError(`${field} must not be empty.`);
  if (trimmed.length > maxLen) throw new ValidationError(`${field} exceeds maximum length of ${maxLen} characters.`);
  return trimmed;
}

export function validateSopText(raw: unknown, field = 'proposedText'): string {
  if (typeof raw !== 'string') throw new ValidationError(`${field} must be a string.`);
  const trimmed = raw.trim();
  if (trimmed.length === 0) throw new ValidationError(`${field} must not be empty.`);
  if (trimmed.length > MAX_SOP_TEXT_LENGTH) {
    throw new ValidationError(`${field} exceeds maximum length of ${MAX_SOP_TEXT_LENGTH} characters.`);
  }
  return trimmed;
}

export function validateScenarioId(raw: unknown): ScenarioId {
  if (typeof raw !== 'string' || !ALLOWED_SCENARIOS.has(raw as ScenarioId)) {
    throw new ValidationError('Invalid scenarioId (expected BRAKE_CALIPER_TORQUE or EV_BATTERY_THERMAL).');
  }
  return raw as ScenarioId;
}

export function validateInvariants(raw: unknown): SafetyInvariant[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new ValidationError('invariants must be a non-empty array with at least 1 locked safety invariant.');
  }
  if (raw.length > 25) {
    throw new ValidationError('invariants cannot exceed 25 items per SOP binding.');
  }
  const seenIds = new Set<string>();
  return raw.map((item, idx) => {
    if (!item || typeof item !== 'object') {
      throw new ValidationError(`invariants[${idx}] must be an object.`);
    }
    const obj = item as Record<string, unknown>;
    const id = validateShortText(obj.id, `invariants[${idx}].id`, 40);
    if (seenIds.has(id)) throw new ValidationError(`Duplicate invariant id "${id}".`);
    seenIds.add(id);

    if (typeof obj.category !== 'string' || !ALLOWED_CATEGORIES.has(obj.category)) {
      throw new ValidationError(`invariants[${idx}].category is invalid.`);
    }
    if (typeof obj.severity !== 'string' || !ALLOWED_SEVERITIES.has(obj.severity)) {
      throw new ValidationError(`invariants[${idx}].severity must be CRITICAL or HIGH.`);
    }

    const label = validateShortText(obj.label, `invariants[${idx}].label`, 120);
    const expectedClause = validateShortText(obj.expectedClause, `invariants[${idx}].expectedClause`, 300);

    const inv: SafetyInvariant = {
      id,
      category: obj.category as SafetyInvariant['category'],
      label,
      expectedClause,
      severity: obj.severity as SafetyInvariant['severity'],
    };

    if (inv.category === 'PROHIBITION') {
      if (obj.requiredPhrase !== undefined) {
        inv.requiredPhrase = validateShortText(obj.requiredPhrase, `invariants[${idx}].requiredPhrase`, 160);
      }
      if (obj.forbiddenPatterns !== undefined) {
        if (!Array.isArray(obj.forbiddenPatterns) || obj.forbiddenPatterns.length > 20) {
          throw new ValidationError(`invariants[${idx}].forbiddenPatterns must be an array (max 20).`);
        }
        inv.forbiddenPatterns = obj.forbiddenPatterns.map((p, pi) =>
          validateShortText(p, `invariants[${idx}].forbiddenPatterns[${pi}]`, 80),
        );
      }
      if (!inv.requiredPhrase && (!inv.forbiddenPatterns || inv.forbiddenPatterns.length === 0)) {
        throw new ValidationError(`PROHIBITION invariant "${id}" requires requiredPhrase or forbiddenPatterns.`);
      }
    } else {
      if (typeof obj.unit !== 'string' || !ALLOWED_UNITS.has(obj.unit)) {
        throw new ValidationError(`invariants[${idx}].unit must be one of Nm, C, hours, cycles, %.`);
      }
      inv.unit = obj.unit;
      if (obj.minValue !== undefined) {
        if (typeof obj.minValue !== 'number' || !Number.isFinite(obj.minValue)) {
          throw new ValidationError(`invariants[${idx}].minValue must be a finite number.`);
        }
        inv.minValue = obj.minValue;
      }
      if (obj.maxValue !== undefined) {
        if (typeof obj.maxValue !== 'number' || !Number.isFinite(obj.maxValue)) {
          throw new ValidationError(`invariants[${idx}].maxValue must be a finite number.`);
        }
        inv.maxValue = obj.maxValue;
      }
      if (inv.minValue === undefined && inv.maxValue === undefined) {
        throw new ValidationError(`Numeric invariant "${id}" requires minValue and/or maxValue.`);
      }
      if (inv.minValue !== undefined && inv.maxValue !== undefined && inv.minValue > inv.maxValue) {
        throw new ValidationError(`Numeric invariant "${id}" has minValue > maxValue.`);
      }
    }

    return inv;
  });
}
