export type LineageStageId =
  | 'FIELD_DEFECT'
  | 'BATCH_ISOLATION'
  | 'ROOT_CAUSE'
  | 'SOP_CONTROL'
  | 'VERIFICATION_SEAL';

export const LINEAGE_STAGES: ReadonlyArray<{ id: LineageStageId; label: string }> = [
  { id: 'FIELD_DEFECT', label: 'Field Defect Report' },
  { id: 'BATCH_ISOLATION', label: 'Batch Isolation' },
  { id: 'ROOT_CAUSE', label: 'Root Cause Analysis' },
  { id: 'SOP_CONTROL', label: 'SOP Control Lock' },
  { id: 'VERIFICATION_SEAL', label: 'Verification Seal' },
];

export type NodeStatus = 'PENDING' | 'SEALED' | 'COMPROMISED';
export type Severity = 'CRITICAL' | 'HIGH' | 'NOMINAL';
export type ScenarioId = 'BRAKE_CALIPER_TORQUE' | 'EV_BATTERY_THERMAL';

export interface LineageNode {
  stage: LineageStageId;
  label: string;
  status: NodeStatus;
  summary: string;
  actor: string;
  timestamp: string;
  evidenceRef: string;
  /** Optional cryptographic binding digest linking SOP_CONTROL to baselineHash + invariantsHash */
  sopSealDigest?: string;
  prevHash: string;
  hash: string;
}

export interface SafetyInvariant {
  id: string;
  category: 'TORQUE' | 'TEMPERATURE' | 'INTERVAL' | 'PROHIBITION';
  label: string;
  expectedClause: string;
  minValue?: number;
  maxValue?: number;
  unit?: string;
  requiredPhrase?: string;
  forbiddenPatterns?: string[];
  severity: 'CRITICAL' | 'HIGH';
}

export interface SopBinding {
  pageId: string;
  pageTitle: string;
  spaceKey: string;
  boundIssueKey: string;
  /** Normalized baseline SOP text (bounded to MAX_SOP_TEXT_LENGTH) */
  baselineText: string;
  /** Short excerpt of the latest checked SOP text (never stores unbounded duplicate body) */
  currentExcerpt: string;
  baselineHash: string;
  currentHash: string;
  invariantsHash: string;
  invariants: SafetyInvariant[];
  boundAt: string;
  lastCheckedAt: string;
}

export interface InvariantViolation {
  invariantId: string;
  label: string;
  severity: 'CRITICAL' | 'HIGH';
  expectedClause: string;
  observedExcerpt: string;
  reason: string;
}

export interface RegressionAlert {
  id: string;
  detectedAt: string;
  simulatedDay: number;
  sopPageId: string;
  sopPageTitle: string;
  severity: Severity;
  violations: InvariantViolation[];
  previousClause: string;
  modifiedClause: string;
  recommendedAction: string;
}

export type ChainIntegrityStatus = 'SEALED' | 'IN_PROGRESS' | 'TAMPERED' | 'REGRESSION_DETECTED';

export interface ProductionLineConfidence {
  score: number;
  level: Severity;
  integrityStatus: ChainIntegrityStatus;
  completedStages: number;
  totalStages: number;
  activeViolationsCount: number;
  rationale: string[];
}

export interface AuditLogEntry {
  at: string;
  actor: string;
  action: string;
  detail: string;
}

export type LedgerEventType =
  | 'SOP_BOUND'
  | 'SOP_REGRESSION'
  | 'SOP_RESTORED'
  | 'CHAIN_VERIFIED'
  | 'SCHEDULED_AUDIT';

/** Append-only cryptographically chained post-seal ledger events (cannot be silently erased). */
export interface LedgerEvent {
  id: string;
  type: LedgerEventType;
  at: string;
  actor: string;
  simulatedDay: number;
  sopPageId?: string;
  sopHash?: string;
  invariantsHash?: string;
  detail: string;
  prevHash: string;
  hash: string;
}

export interface CapaRecord {
  schemaVersion: 2;
  /** Optimistic concurrency version incremented on every persisted write */
  version: number;
  /** True only for simulated/demo CAPAs; real CAPAs cannot be overwritten by demo buttons */
  isDemo: boolean;
  issueKey: string;
  batchId: string;
  productLine: string;
  standard: 'IATF 16949' | 'ISO 13485';
  scenarioId?: ScenarioId;
  simulatedDay: number;
  nodes: LineageNode[];
  sopBinding: SopBinding | null;
  regressionAlert: RegressionAlert | null;
  confidence: ProductionLineConfidence;
  /** Append-only cryptographic ledger for SOP bindings, regressions, restorations, and audits */
  ledger: LedgerEvent[];
  /** Bounded ring-buffer of recent audit log entries (max 100) */
  auditLog: AuditLogEntry[];
  /** Count and rolling SHA-256 digest of evicted audit entries to keep KVS bounded over 365+ days */
  archivedAuditCount: number;
  archivedAuditHash: string;
  createdAt: string;
  updatedAt: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  brokenAtStage?: LineageStageId;
  expectedHash?: string;
  actualHash?: string;
  checkedNodes: number;
  checkedLedgerEvents: number;
  message: string;
}
