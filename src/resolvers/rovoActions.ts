import { verifyChainIntegrity } from '../engine/cryptoSeal';
import { evaluateSopRegression } from '../engine/regressionEngine';
import {
  assertCanBrowseIssue,
  assertCanReadConfluencePage,
  PermissionError,
  type PermissionFetcher,
} from '../security/permissions';
import {
  validateIssueKey,
  validatePageId,
  validateSopText,
  ValidationError,
} from '../security/validate';
import {
  loadLatestSopEntry,
  loadRecord,
  loadSopEntry,
  type KvsAdapter,
} from '../storage/capaStorage';

export type McpStatus = 'OK' | 'UNSAFE' | 'TAMPERED' | 'NOT_FOUND' | 'FORBIDDEN' | 'INVALID_INPUT';

export interface RovoActionDeps {
  fetcher?: PermissionFetcher;
  store?: KvsAdapter;
}

function classifyError(err: unknown): { status: 'FORBIDDEN' | 'INVALID_INPUT'; message: string } {
  if (err instanceof PermissionError) return { status: 'FORBIDDEN', message: err.message };
  if (err instanceof ValidationError) return { status: 'INVALID_INPUT', message: err.message };
  return { status: 'INVALID_INPUT', message: 'Request could not be validated.' };
}

/**
 * Action 1: `get-capa-lineage`
 * Returns strictly structured safety telemetry (NO raw SOP body or free-text audit logs
 * to prevent indirect prompt injection into Rovo/MCP clients).
 */
export async function getCapaLineageAction(
  payload: { issueKey?: unknown } | undefined,
  _context?: unknown,
  deps?: RovoActionDeps,
) {
  try {
    let key: string;
    if (payload?.issueKey !== undefined && String(payload.issueKey).trim().length > 0) {
      key = validateIssueKey(payload.issueKey);
    } else {
      const latest = await loadLatestSopEntry(deps?.store);
      if (!latest) {
        return {
          status: 'NOT_FOUND' as McpStatus,
          message: 'No active CAPA record found yet. Run a simulation or bind an SOP in Jira first.',
        };
      }
      key = latest.issueKey;
    }

    await assertCanBrowseIssue(key, deps?.fetcher);
    const rec = await loadRecord(key, deps?.store);
    if (!rec) {
      return {
        status: 'NOT_FOUND' as McpStatus,
        issueKey: key,
        message: `No CAPA record found for ${key}.`,
      };
    }

    const verification = verifyChainIntegrity(rec.nodes, rec.sopBinding, rec.ledger);
    const status: McpStatus = !verification.valid
      ? 'TAMPERED'
      : rec.regressionAlert
        ? 'UNSAFE'
        : 'OK';

    return {
      status,
      issueKey: rec.issueKey,
      batchId: rec.batchId,
      standard: rec.standard,
      simulatedDay: rec.simulatedDay,
      confidenceScore: rec.confidence.score,
      integrityStatus: rec.confidence.integrityStatus,
      completedStages: rec.confidence.completedStages,
      totalStages: rec.confidence.totalStages,
      stages: rec.nodes.map((n) => ({
        stage: n.stage,
        status: n.status,
        hashPrefix: n.hash ? n.hash.slice(0, 8) : null,
      })),
      boundSop: rec.sopBinding
        ? {
            pageId: rec.sopBinding.pageId,
            pageTitle: rec.sopBinding.pageTitle,
            baselineHashPrefix: rec.sopBinding.baselineHash.slice(0, 8),
            currentHashPrefix: rec.sopBinding.currentHash.slice(0, 8),
            invariantCount: rec.sopBinding.invariants.length,
          }
        : null,
      activeViolationCount: rec.regressionAlert?.violations.length ?? 0,
      violations: (rec.regressionAlert?.violations ?? []).map((v) => ({
        invariantId: v.invariantId,
        label: v.label,
        severity: v.severity,
        reason: v.reason,
      })),
    };
  } catch (err) {
    return classifyError(err);
  }
}

/**
 * Action 2: `verify-sop-safety`
 * Deterministically evaluates proposed SOP text against locked safety invariants.
 * Checks Jira issue permission (and Confluence page permission for real pages).
 */
export async function verifySopSafetyAction(
  payload: { pageId?: unknown; proposedText?: unknown } | undefined,
  _context?: unknown,
  deps?: RovoActionDeps,
) {
  try {
    const proposedText = validateSopText(payload?.proposedText, 'proposedText');
    let pageId: string | undefined;
    if (payload?.pageId !== undefined && String(payload.pageId).trim().length > 0) {
      pageId = validatePageId(payload.pageId);
    }

    const entry = pageId
      ? await loadSopEntry(pageId, deps?.store)
      : await loadLatestSopEntry(deps?.store);

    if (!entry) {
      return {
        status: 'NOT_FOUND' as McpStatus,
        violations: [],
        message: 'No protected SOP binding found in storage. Bind an SOP or run a CAPA simulation in Jira first.',
      };
    }

    await assertCanBrowseIssue(entry.issueKey, deps?.fetcher);
    if (!entry.isDemo && !entry.pageId.startsWith('demo-sop-')) {
      await assertCanReadConfluencePage(entry.pageId, deps?.fetcher);
    }

    const rec = await loadRecord(entry.issueKey, deps?.store);
    const binding = rec?.sopBinding ?? entry.binding;
    const verification = rec
      ? verifyChainIntegrity(rec.nodes, rec.sopBinding, rec.ledger)
      : { valid: true, message: 'No record chain to verify.' };

    if (!verification.valid) {
      return {
        status: 'TAMPERED' as McpStatus,
        issueKey: entry.issueKey,
        sopPageTitle: binding.pageTitle,
        severity: 'CRITICAL' as const,
        violations: [],
        recommendedAction: `Chain integrity failed (${verification.message}). Escalate immediately.`,
      };
    }

    const result = evaluateSopRegression(binding, proposedText, rec?.simulatedDay ?? 90);
    const status: McpStatus = result.alert ? 'UNSAFE' : 'OK';

    return {
      status,
      issueKey: entry.issueKey,
      sopPageTitle: binding.pageTitle,
      severity: result.severity,
      baselineHashPrefix: binding.baselineHash.slice(0, 8),
      proposedHashPrefix: result.updatedBinding.currentHash.slice(0, 8),
      violations: (result.alert?.violations ?? []).map((v) => ({
        invariantId: v.invariantId,
        label: v.label,
        severity: v.severity,
        expectedClause: v.expectedClause,
        reason: v.reason,
      })),
      recommendedAction:
        result.alert?.recommendedAction ?? 'All locked safety invariants are satisfied.',
    };
  } catch (err) {
    return { ...classifyError(err), violations: [] };
  }
}

/**
 * Action 3: `verify-sha256-chain`
 * Recomputes SHA-256 hashes across all sealed stages, ledger events, and SOP invariant seals.
 * Returns fresh recomputed status and top-level `status` matching SKILL.md verbatim.
 */
export async function verifySha256ChainAction(
  payload: { issueKey?: unknown } | undefined,
  _context?: unknown,
  deps?: RovoActionDeps,
) {
  try {
    let key: string;
    if (payload?.issueKey !== undefined && String(payload.issueKey).trim().length > 0) {
      key = validateIssueKey(payload.issueKey);
    } else {
      const latest = await loadLatestSopEntry(deps?.store);
      if (!latest) {
        return {
          status: 'NOT_FOUND' as McpStatus,
          valid: false,
          message: 'No CAPA issue found to verify.',
        };
      }
      key = latest.issueKey;
    }

    await assertCanBrowseIssue(key, deps?.fetcher);
    const rec = await loadRecord(key, deps?.store);
    if (!rec) {
      return {
        status: 'NOT_FOUND' as McpStatus,
        valid: false,
        issueKey: key,
        message: `No CAPA record found for ${key}.`,
      };
    }

    const verification = verifyChainIntegrity(rec.nodes, rec.sopBinding, rec.ledger);
    const freshConfidence = rec.confidence;
    const status: McpStatus = !verification.valid
      ? 'TAMPERED'
      : rec.regressionAlert
        ? 'UNSAFE'
        : 'OK';

    return {
      status,
      valid: verification.valid,
      issueKey: key,
      batchId: rec.batchId,
      standard: rec.standard,
      confidenceScore: verification.valid ? freshConfidence.score : Math.min(freshConfidence.score, 20),
      integrityStatus: !verification.valid
        ? 'TAMPERED'
        : rec.regressionAlert
          ? 'REGRESSION_DETECTED'
          : freshConfidence.integrityStatus,
      checkedNodes: verification.checkedNodes,
      checkedLedgerEvents: verification.checkedLedgerEvents,
      brokenAtStage: verification.brokenAtStage ?? null,
      message: verification.message,
    };
  } catch (err) {
    return { ...classifyError(err), valid: false };
  }
}
