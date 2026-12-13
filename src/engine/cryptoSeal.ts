import { createHash } from 'node:crypto';
import type {
  ChainVerificationResult,
  LedgerEvent,
  LineageNode,
  LineageStageId,
  NodeStatus,
  SafetyInvariant,
  SopBinding,
} from './types';

export const GENESIS_HASH = '0'.repeat(64);

/** Unicode NFC + normalized line endings SHA-256 hex digest. */
export function hashText(text: string): string {
  const normalized = text.normalize('NFC').replace(/\r\n/g, '\n').trim();
  return createHash('sha256').update(normalized, 'utf8').digest('hex');
}

/** Deterministic canonical SHA-256 digest of safety invariants (sorted by id, fixed tuple order). */
export function hashInvariants(invariants: ReadonlyArray<SafetyInvariant>): string {
  const sorted = [...invariants].sort((a, b) => a.id.localeCompare(b.id));
  const canonical = JSON.stringify(
    sorted.map((inv) => [
      inv.id,
      inv.category,
      inv.label,
      inv.expectedClause,
      inv.minValue ?? null,
      inv.maxValue ?? null,
      inv.unit ?? null,
      inv.requiredPhrase ?? null,
      inv.forbiddenPatterns ? [...inv.forbiddenPatterns].sort() : null,
      inv.severity,
    ]),
  );
  return createHash('sha256').update(canonical.normalize('NFC'), 'utf8').digest('hex');
}

/** Combined cryptographic seal linking an SOP baseline text hash with its locked invariants hash. */
export function computeSopSealDigest(baselineHash: string, invariantsHash: string): string {
  return hashText(`${baselineHash}:${invariantsHash}`);
}

export interface StageHashInput {
  prevHash: string;
  stage: LineageStageId;
  label: string;
  status: NodeStatus;
  summary: string;
  actor: string;
  timestamp: string;
  evidenceRef: string;
  sopSealDigest?: string;
}

export function computeStageHash(input: StageHashInput): string {
  const canonical = JSON.stringify([
    input.prevHash,
    input.stage,
    input.label,
    input.status,
    input.summary,
    input.actor,
    input.timestamp,
    input.evidenceRef,
    input.sopSealDigest ?? '',
  ]);
  return createHash('sha256').update(canonical.normalize('NFC'), 'utf8').digest('hex');
}

export function sealLineageNode(
  node: Omit<LineageNode, 'hash' | 'status' | 'prevHash'>,
  prevHash: string,
): LineageNode {
  const status: NodeStatus = 'SEALED';
  const hash = computeStageHash({
    prevHash,
    stage: node.stage,
    label: node.label,
    status,
    summary: node.summary,
    actor: node.actor,
    timestamp: node.timestamp,
    evidenceRef: node.evidenceRef,
    sopSealDigest: node.sopSealDigest,
  });
  return { ...node, status, prevHash, hash };
}

export function computeLedgerEventHash(
  event: Omit<LedgerEvent, 'hash'>,
): string {
  const canonical = JSON.stringify([
    event.prevHash,
    event.id,
    event.type,
    event.at,
    event.actor,
    event.simulatedDay,
    event.sopPageId ?? '',
    event.sopHash ?? '',
    event.invariantsHash ?? '',
    event.detail,
  ]);
  return createHash('sha256').update(canonical.normalize('NFC'), 'utf8').digest('hex');
}

export function appendLedgerEvent(
  ledger: ReadonlyArray<LedgerEvent>,
  nodes: ReadonlyArray<LineageNode>,
  input: Omit<LedgerEvent, 'id' | 'prevHash' | 'hash'>,
): LedgerEvent[] {
  const lastLedger = ledger[ledger.length - 1];
  const lastSealedNode = [...nodes].reverse().find((n) => n.status !== 'PENDING');
  const prevHash = lastLedger ? lastLedger.hash : lastSealedNode ? lastSealedNode.hash : GENESIS_HASH;
  const id = `EVT-${ledger.length + 1}`;
  const partial: Omit<LedgerEvent, 'hash'> = { ...input, id, prevHash };
  const hash = computeLedgerEventHash(partial);
  return [...ledger, { ...partial, hash }];
}

/**
 * Verifies:
 * 1) Every sealed/compromised LineageNode links cleanly with intact SHA-256 digest (and no gaps).
 * 2) Every append-only LedgerEvent links cleanly with intact SHA-256 digest.
 * 3) If a SopBinding is present, its baselineHash and invariants match its cryptographic seal
 *    in both the SOP_BOUND ledger event and any SOP_CONTROL node sopSealDigest.
 */
export function verifyChainIntegrity(
  nodes: ReadonlyArray<LineageNode>,
  sopBinding?: SopBinding | null,
  ledger: ReadonlyArray<LedgerEvent> = [],
): ChainVerificationResult {
  let prev = GENESIS_HASH;
  let checkedNodes = 0;
  let sawPending = false;

  for (const node of nodes) {
    if (node.status === 'PENDING') {
      sawPending = true;
      continue;
    }
    if (sawPending) {
      return {
        valid: false,
        brokenAtStage: node.stage,
        checkedNodes,
        checkedLedgerEvents: 0,
        message: `Integrity gap at ${node.stage}: sealed stage found after a PENDING stage.`,
      };
    }
    checkedNodes++;
    if (node.prevHash !== prev) {
      return {
        valid: false,
        brokenAtStage: node.stage,
        expectedHash: prev,
        actualHash: node.prevHash,
        checkedNodes,
        checkedLedgerEvents: 0,
        message: `Broken link at ${node.stage}: prevHash does not match previous seal.`,
      };
    }
    // Note: SOP_CONTROL may display COMPROMISED on active regression; hash is computed against immutable SEALED state.
    const statusForHash: NodeStatus = node.status === 'COMPROMISED' ? 'SEALED' : node.status;
    const recomputed = computeStageHash({
      prevHash: node.prevHash,
      stage: node.stage,
      label: node.label,
      status: statusForHash,
      summary: node.summary,
      actor: node.actor,
      timestamp: node.timestamp,
      evidenceRef: node.evidenceRef,
      sopSealDigest: node.sopSealDigest,
    });
    if (recomputed !== node.hash) {
      return {
        valid: false,
        brokenAtStage: node.stage,
        expectedHash: recomputed,
        actualHash: node.hash,
        checkedNodes,
        checkedLedgerEvents: 0,
        message: `Tampering detected at ${node.stage}: content no longer matches its SHA-256 seal.`,
      };
    }
    prev = node.hash;
  }

  // Verify append-only ledger events
  let checkedLedgerEvents = 0;
  let latestBoundEvent: LedgerEvent | undefined;
  let expectedLedgerPrev: string | null = null;

  for (const evt of ledger) {
    checkedLedgerEvents++;
    if (expectedLedgerPrev !== null && evt.prevHash !== expectedLedgerPrev) {
      return {
        valid: false,
        brokenAtStage: 'SOP_CONTROL',
        expectedHash: expectedLedgerPrev,
        actualHash: evt.prevHash,
        checkedNodes,
        checkedLedgerEvents,
        message: `Broken ledger link at ${evt.id}: prevHash mismatch.`,
      };
    }
    const recomputed = computeLedgerEventHash({
      id: evt.id,
      type: evt.type,
      at: evt.at,
      actor: evt.actor,
      simulatedDay: evt.simulatedDay,
      sopPageId: evt.sopPageId,
      sopHash: evt.sopHash,
      invariantsHash: evt.invariantsHash,
      detail: evt.detail,
      prevHash: evt.prevHash,
    });
    if (recomputed !== evt.hash) {
      return {
        valid: false,
        brokenAtStage: 'SOP_CONTROL',
        expectedHash: recomputed,
        actualHash: evt.hash,
        checkedNodes,
        checkedLedgerEvents,
        message: `Tampering detected in audit ledger event ${evt.id}.`,
      };
    }
    if (evt.type === 'SOP_BOUND') latestBoundEvent = evt;
    expectedLedgerPrev = evt.hash;
  }

  // Verify SOP binding invariants & baselineText integrity against cryptographic seals (P0-4)
  if (sopBinding) {
    const recomputedBaselineHash = hashText(sopBinding.baselineText);
    const recomputedInvHash = hashInvariants(sopBinding.invariants);
    if (recomputedBaselineHash !== sopBinding.baselineHash) {
      return {
        valid: false,
        brokenAtStage: 'SOP_CONTROL',
        expectedHash: sopBinding.baselineHash,
        actualHash: recomputedBaselineHash,
        checkedNodes,
        checkedLedgerEvents,
        message: 'Tampering detected: SOP baseline text does not match its sealed SHA-256 hash.',
      };
    }
    if (recomputedInvHash !== sopBinding.invariantsHash) {
      return {
        valid: false,
        brokenAtStage: 'SOP_CONTROL',
        expectedHash: sopBinding.invariantsHash,
        actualHash: recomputedInvHash,
        checkedNodes,
        checkedLedgerEvents,
        message: 'Tampering detected: locked safety invariants were modified after SOP binding.',
      };
    }
    if (sopBinding.invariants.length === 0) {
      return {
        valid: false,
        brokenAtStage: 'SOP_CONTROL',
        checkedNodes,
        checkedLedgerEvents,
        message: 'Tampering detected: SOP binding has zero safety invariants.',
      };
    }
    const sopNode = nodes.find((n) => n.stage === 'SOP_CONTROL');
    if (sopNode?.sopSealDigest) {
      const expectedDigest = computeSopSealDigest(recomputedBaselineHash, recomputedInvHash);
      if (expectedDigest !== sopNode.sopSealDigest) {
        return {
          valid: false,
          brokenAtStage: 'SOP_CONTROL',
          expectedHash: sopNode.sopSealDigest,
          actualHash: expectedDigest,
          checkedNodes,
          checkedLedgerEvents,
          message: 'Tampering detected: SOP binding no longer matches the sealed SOP_CONTROL stage digest.',
        };
      }
    }
    if (latestBoundEvent) {
      if (
        latestBoundEvent.sopHash !== recomputedBaselineHash ||
        latestBoundEvent.invariantsHash !== recomputedInvHash
      ) {
        return {
          valid: false,
          brokenAtStage: 'SOP_CONTROL',
          expectedHash: latestBoundEvent.invariantsHash,
          actualHash: recomputedInvHash,
          checkedNodes,
          checkedLedgerEvents,
          message: 'Tampering detected: SOP binding diverges from the sealed SOP_BOUND ledger event.',
        };
      }
    }
  } else if (latestBoundEvent) {
    return {
      valid: false,
      brokenAtStage: 'SOP_CONTROL',
      checkedNodes,
      checkedLedgerEvents,
      message: 'Tampering detected: previously bound Confluence SOP was stripped from CAPA record.',
    };
  }

  return {
    valid: true,
    checkedNodes,
    checkedLedgerEvents,
    message:
      checkedNodes === 0
        ? 'No sealed stages yet.'
        : `All ${checkedNodes} sealed stage(s) and ${checkedLedgerEvents} ledger event(s) verified.`,
  };
}
