import {
  appendLedgerEvent,
  computeSopSealDigest,
  GENESIS_HASH,
  hashInvariants,
  hashText,
  sealLineageNode,
  verifyChainIntegrity,
} from './cryptoSeal';
import {
  calculateLineConfidence,
  evaluateSopRegression,
  MAX_EXCERPT_LENGTH,
  normalizeSopText,
} from './regressionEngine';
import type {
  AuditLogEntry,
  CapaRecord,
  LineageNode,
  SafetyInvariant,
  ScenarioId,
  SopBinding,
} from './types';
import { LINEAGE_STAGES } from './types';

export const MAX_AUDIT_ENTRIES = 20;
export const MAX_LEDGER_ENTRIES = 20;
export const MAX_STORED_BASELINE_LENGTH = 6_000;

export function emptyNodes(): LineageNode[] {
  return LINEAGE_STAGES.map((s) => ({
    stage: s.id,
    label: s.label,
    status: 'PENDING',
    summary: '',
    actor: '',
    timestamp: '',
    evidenceRef: '',
    prevHash: '',
    hash: '',
  }));
}

/** Appends to bounded audit ring-buffer; evicted entries are folded into archivedAuditHash so KVS never overflows. */
export function appendAuditLog(
  record: Pick<CapaRecord, 'auditLog' | 'archivedAuditCount' | 'archivedAuditHash'>,
  entry: AuditLogEntry,
): Pick<CapaRecord, 'auditLog' | 'archivedAuditCount' | 'archivedAuditHash'> {
  const combined = [...record.auditLog, entry];
  if (combined.length <= MAX_AUDIT_ENTRIES) {
    return {
      auditLog: combined,
      archivedAuditCount: record.archivedAuditCount,
      archivedAuditHash: record.archivedAuditHash,
    };
  }
  const overflow = combined.length - MAX_AUDIT_ENTRIES;
  const evicted = combined.slice(0, overflow);
  const kept = combined.slice(overflow);
  let rolling = record.archivedAuditHash || GENESIS_HASH;
  for (const e of evicted) {
    rolling = hashText(`${rolling}|${e.at}|${e.actor}|${e.action}|${e.detail}`);
  }
  return {
    auditLog: kept,
    archivedAuditCount: record.archivedAuditCount + evicted.length,
    archivedAuditHash: rolling,
  };
}

export function recompute(record: CapaRecord): CapaRecord {
  const chain = verifyChainIntegrity(record.nodes, record.sopBinding, record.ledger);
  return { ...record, confidence: calculateLineConfidence(record, chain) };
}

export function createInitialCapaRecord(
  issueKey: string,
  batchId = 'UNASSIGNED',
  now = new Date().toISOString(),
  isDemo = false,
): CapaRecord {
  return recompute({
    schemaVersion: 2,
    version: 1,
    isDemo,
    issueKey,
    batchId,
    productLine: 'Unspecified production line',
    standard: 'IATF 16949',
    simulatedDay: 0,
    nodes: emptyNodes(),
    sopBinding: null,
    regressionAlert: null,
    confidence: undefined as never,
    ledger: [],
    auditLog: [],
    archivedAuditCount: 0,
    archivedAuditHash: GENESIS_HASH,
    createdAt: now,
    updatedAt: now,
  });
}

export function advanceRecordStage(
  record: CapaRecord,
  payload: { summary: string; actor: string; evidenceRef?: string; timestamp?: string; sopSealDigest?: string },
): CapaRecord {
  const idx = record.nodes.findIndex((n) => n.status === 'PENDING');
  if (idx < 0) return record;
  const prevHash = idx === 0 ? GENESIS_HASH : record.nodes[idx - 1].hash;
  const ts = payload.timestamp ?? new Date().toISOString();
  const cur = record.nodes[idx];
  const sealed = sealLineageNode(
    {
      stage: cur.stage,
      label: cur.label,
      summary: payload.summary,
      actor: payload.actor,
      timestamp: ts,
      evidenceRef: payload.evidenceRef ?? 'n/a',
      sopSealDigest: payload.sopSealDigest,
    },
    prevHash,
  );
  const nodes = record.nodes.map((n, i) => (i === idx ? sealed : n));
  const audit = appendAuditLog(record, {
    at: ts,
    actor: payload.actor,
    action: `SEAL_${cur.stage}`,
    detail: `hash ${sealed.hash.slice(0, 8)}`,
  });
  return recompute({
    ...record,
    nodes,
    ...audit,
    updatedAt: ts,
  });
}

export function bindSopToRecord(
  record: CapaRecord,
  params: {
    pageId: string;
    pageTitle: string;
    spaceKey: string;
    baselineText: string;
    invariants: SafetyInvariant[];
    actor: string;
    now?: string;
  },
): CapaRecord {
  const now = params.now ?? new Date().toISOString();
  const fullNormalized = normalizeSopText(params.baselineText);
  const normalized =
    fullNormalized.length > MAX_STORED_BASELINE_LENGTH
      ? fullNormalized.slice(0, MAX_STORED_BASELINE_LENGTH)
      : fullNormalized;
  const baselineHash = hashText(normalized);
  const invariantsHash = hashInvariants(params.invariants);
  const binding: SopBinding = {
    pageId: params.pageId,
    pageTitle: params.pageTitle,
    spaceKey: params.spaceKey,
    boundIssueKey: record.issueKey,
    baselineText: normalized,
    currentExcerpt:
      normalized.length > MAX_EXCERPT_LENGTH
        ? `${normalized.slice(0, MAX_EXCERPT_LENGTH)}…`
        : normalized,
    baselineHash,
    currentHash: baselineHash,
    invariantsHash,
    invariants: params.invariants,
    boundAt: now,
    lastCheckedAt: now,
  };
  const ledger = appendLedgerEvent(record.ledger, record.nodes, {
    type: 'SOP_BOUND',
    at: now,
    actor: params.actor,
    simulatedDay: record.simulatedDay,
    sopPageId: binding.pageId,
    sopHash: baselineHash,
    invariantsHash,
    detail: `Bound ${binding.pageTitle} (${binding.invariants.length} invariants)`,
  });
  const audit = appendAuditLog(record, {
    at: now,
    actor: params.actor,
    action: 'BIND_SOP',
    detail: `${binding.pageTitle} (${baselineHash.slice(0, 8)})`,
  });
  return recompute({
    ...record,
    sopBinding: binding,
    regressionAlert: null,
    ledger,
    ...audit,
    updatedAt: now,
  });
}

interface Scenario {
  id: ScenarioId;
  batchId: string;
  productLine: string;
  standard: CapaRecord['standard'];
  steps: Array<{ day: number; actor: string; summary: string; evidenceRef: string }>;
  sop: { pageId: string; pageTitle: string; spaceKey: string; text: string; invariants: SafetyInvariant[] };
  mutation: { modifiedText: string; actor: string; simulatedDay: number };
}

const BRAKE_SOP = `SOP-BRK-402: Caliper Mounting Bolt Torque Control
1. Mounting bolts MUST be tightened to 42–48 Nm using a calibrated torque wrench.
2. Torque wrench calibration MUST be verified every 4 hours.
3. DO NOT BYPASS the torque verification station under any circumstance.`;

const BATTERY_SOP = `SOP-BAT-881: Thermal Seal Cure & Leak Verification
1. Thermal seal cure temperature MUST be held at 115–125 C for the full cure cycle.
2. 100% ultrasonic inspection of every sealed cell is mandatory.
3. DO NOT BYPASS the helium leak verification station.`;

export const SCENARIO_PRESETS: Record<ScenarioId, Scenario> = {
  BRAKE_CALIPER_TORQUE: {
    id: 'BRAKE_CALIPER_TORQUE',
    batchId: 'BC-2026-09',
    productLine: 'Automotive Brake Caliper Line 3',
    standard: 'IATF 16949',
    steps: [
      { day: 1, actor: 'Field Quality (Dealer Network)', summary: 'Field reports of caliper bolt loosening and brake pull on vehicles from batch BC-2026-09.', evidenceRef: 'FIELD-RPT-7741' },
      { day: 7, actor: 'Plant Quality Manager', summary: 'Batch BC-2026-09 (4,200 units) quarantined; 312 units in transit recalled to hold.', evidenceRef: 'QH-2026-0912' },
      { day: 21, actor: 'Process Engineering', summary: 'Root cause: torque wrench drift (+9 Nm over-range) after calibration interval exceeded 12 hours.', evidenceRef: '8D-REPORT-114' },
      { day: 35, actor: 'Document Control', summary: 'SOP-BRK-402 locked with torque 42–48 Nm, 4-hour calibration, and no-bypass control.', evidenceRef: 'CONFLUENCE:SOP-BRK-402' },
      { day: 60, actor: 'Quality Auditor', summary: 'Effectiveness verified: 60 days, 0 recurrence across 18,000 units. CAPA sealed.', evidenceRef: 'AUDIT-IATF-2026-33' },
    ],
    sop: {
      pageId: 'demo-sop-brk-402',
      pageTitle: 'SOP-BRK-402: Caliper Mounting Bolt Torque Control',
      spaceKey: 'MFG',
      text: BRAKE_SOP,
      invariants: [
        { id: 'BRK-TORQUE', category: 'TORQUE', label: 'Bolt torque range', expectedClause: 'Tighten to 42–48 Nm', minValue: 42, maxValue: 48, unit: 'Nm', severity: 'CRITICAL' },
        { id: 'BRK-CAL', category: 'INTERVAL', label: 'Calibration interval', expectedClause: 'Verify calibration every 4 hours', minValue: 0, maxValue: 4, unit: 'hours', severity: 'HIGH' },
        { id: 'BRK-NOBYPASS', category: 'PROHIBITION', label: 'No bypass of torque station', expectedClause: 'DO NOT BYPASS the torque verification station', requiredPhrase: 'DO NOT BYPASS', forbiddenPatterns: ['bypass permitted', 'may skip', 'optional', 'manual override allowed'], severity: 'CRITICAL' },
      ],
    },
    mutation: {
      actor: 'Shift Supervisor (SOP edit)',
      simulatedDay: 90,
      modifiedText: `SOP-BRK-402: Caliper Mounting Bolt Torque Control
1. Mounting bolts should be tightened to 55–62 Nm to speed up the line.
2. Torque wrench calibration should be verified every 12 hours.
3. Torque verification station is optional; bypass permitted when throughput is low.`,
    },
  },
  EV_BATTERY_THERMAL: {
    id: 'EV_BATTERY_THERMAL',
    batchId: 'EV-4410',
    productLine: 'EV Battery Module Assembly Line 1',
    standard: 'ISO 13485',
    steps: [
      { day: 1, actor: 'Field Service', summary: 'Coolant ingress and thermal alarms traced to micro-cracks in thermal seal, batch EV-4410.', evidenceRef: 'FIELD-RPT-8820' },
      { day: 6, actor: 'Plant Quality Manager', summary: 'Batch EV-4410 (1,150 modules) isolated; shipping hold applied.', evidenceRef: 'QH-2026-1104' },
      { day: 24, actor: 'Materials Engineering', summary: 'Root cause (helium leak test): cure oven ran at 98 C, under-curing the seal.', evidenceRef: '8D-REPORT-207' },
      { day: 38, actor: 'Document Control', summary: 'SOP-BAT-881 locked with 115–125 C cure, 100% ultrasonic inspection, and no-bypass control.', evidenceRef: 'CONFLUENCE:SOP-BAT-881' },
      { day: 60, actor: 'Quality Auditor', summary: 'Effectiveness verified: 0 leak failures in 60 days across 9,400 modules. CAPA sealed.', evidenceRef: 'AUDIT-ISO-2026-41' },
    ],
    sop: {
      pageId: 'demo-sop-bat-881',
      pageTitle: 'SOP-BAT-881: Thermal Seal Cure & Leak Verification',
      spaceKey: 'MFG',
      text: BATTERY_SOP,
      invariants: [
        { id: 'BAT-TEMP', category: 'TEMPERATURE', label: 'Cure temperature range', expectedClause: 'Hold cure at 115–125 C', minValue: 115, maxValue: 125, unit: 'C', severity: 'CRITICAL' },
        { id: 'BAT-INSPECT', category: 'PROHIBITION', label: '100% ultrasonic inspection', expectedClause: '100% ultrasonic inspection is mandatory', requiredPhrase: '100% ultrasonic inspection', forbiddenPatterns: ['sampling', 'optional'], severity: 'HIGH' },
        { id: 'BAT-NOBYPASS', category: 'PROHIBITION', label: 'No bypass of leak station', expectedClause: 'DO NOT BYPASS the helium leak verification station', requiredPhrase: 'DO NOT BYPASS', forbiddenPatterns: ['bypass permitted', 'may skip', 'manual override allowed'], severity: 'CRITICAL' },
      ],
    },
    mutation: {
      actor: 'Process Technician (SOP edit)',
      simulatedDay: 90,
      modifiedText: `SOP-BAT-881: Thermal Seal Cure & Leak Verification
1. Thermal seal cure temperature should be around 95–105 C to save energy.
2. Ultrasonic inspection by sampling is acceptable.
3. Helium leak station may skip when the queue is long.`,
    },
  },
};

const DAY_MS = 86_400_000;
const SIM_START = Date.parse('2026-09-01T08:00:00.000Z');

export function runFactorySimulation(issueKey: string, scenarioId: ScenarioId): CapaRecord {
  const sc = SCENARIO_PRESETS[scenarioId];
  const normalizedSop = normalizeSopText(sc.sop.text);
  const sopSealDigest = computeSopSealDigest(hashText(normalizedSop), hashInvariants(sc.sop.invariants));

  let rec: CapaRecord = {
    ...createInitialCapaRecord(issueKey, sc.batchId, new Date(SIM_START).toISOString(), true),
    productLine: sc.productLine,
    standard: sc.standard,
    scenarioId,
  };
  sc.steps.forEach((step, idx) => {
    rec = advanceRecordStage(rec, {
      summary: step.summary,
      actor: step.actor,
      evidenceRef: step.evidenceRef,
      timestamp: new Date(SIM_START + step.day * DAY_MS).toISOString(),
      sopSealDigest: idx === 3 ? sopSealDigest : undefined,
    });
  });
  const boundAt = new Date(SIM_START + 35 * DAY_MS).toISOString();
  rec = bindSopToRecord(
    { ...rec, simulatedDay: 60 },
    {
      pageId: sc.sop.pageId,
      pageTitle: sc.sop.pageTitle,
      spaceKey: sc.sop.spaceKey,
      baselineText: sc.sop.text,
      invariants: sc.sop.invariants,
      actor: 'Document Control',
      now: boundAt,
    },
  );
  return recompute({ ...rec, simulatedDay: 60, isDemo: true });
}

export function getDay90RegressionMutation(scenarioId: ScenarioId) {
  return SCENARIO_PRESETS[scenarioId].mutation;
}

/**
 * Apply an SOP edit to a record: evaluates invariants, updates SOP_CONTROL status,
 * appends an immutable cryptographic ledger event (SOP_REGRESSION or SOP_RESTORED),
 * and recomputes confidence.
 */
export function applySopEdit(
  record: CapaRecord,
  newText: string,
  simulatedDay: number,
  actor: string,
  now = new Date().toISOString(),
): CapaRecord {
  if (!record.sopBinding) return record;
  const { updatedBinding, alert } = evaluateSopRegression(record.sopBinding, newText, simulatedDay, now);
  const nodes = record.nodes.map((n) =>
    n.stage === 'SOP_CONTROL' && n.status !== 'PENDING'
      ? { ...n, status: alert ? ('COMPROMISED' as const) : ('SEALED' as const) }
      : n,
  );
  const ledger = appendLedgerEvent(record.ledger, nodes, {
    type: alert ? 'SOP_REGRESSION' : 'SOP_RESTORED',
    at: now,
    actor,
    simulatedDay,
    sopPageId: updatedBinding.pageId,
    sopHash: updatedBinding.currentHash,
    invariantsHash: updatedBinding.invariantsHash,
    detail: alert
      ? `${alert.violations.length} violation(s) [${alert.severity}]`
      : 'SOP verified nominal against all locked invariants',
  });
  const audit = appendAuditLog(record, {
    at: now,
    actor,
    action: alert ? 'SOP_REGRESSION' : 'SOP_EDIT_OK',
    detail: alert ? `${alert.violations.length} violation(s)` : 'No invariant breached',
  });
  return recompute({
    ...record,
    nodes,
    sopBinding: updatedBinding,
    regressionAlert: alert,
    ledger,
    ...audit,
    simulatedDay,
    updatedAt: now,
  });
}
