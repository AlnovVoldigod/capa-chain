import Resolver from '@forge/resolver';
import { generateAuditCertificateMarkdown } from '../engine/auditCertificate';
import { appendLedgerEvent, verifyChainIntegrity } from '../engine/cryptoSeal';
import {
  advanceRecordStage,
  appendAuditLog,
  applySopEdit,
  bindSopToRecord,
  createInitialCapaRecord,
  getDay90RegressionMutation,
  recompute,
  runFactorySimulation,
  SCENARIO_PRESETS,
} from '../engine/factorySimulator';
import type { CapaRecord, SafetyInvariant, ScenarioId } from '../engine/types';
import {
  actorFromContext,
  assertCanBrowseIssue,
  assertCanEditIssue,
  assertCanReadConfluencePage,
  PermissionError,
  type PermissionFetcher,
} from '../security/permissions';
import {
  validateInvariants,
  validateIssueKey,
  validatePageId,
  validateScenarioId,
  validateShortText,
  validateSopText,
  ValidationError,
} from '../security/validate';
import {
  deleteRecord,
  loadLatestSopEntry,
  loadRecord,
  loadSopEntry,
  saveRecord,
  updateRecordAtomic,
  type KvsAdapter,
} from '../storage/capaStorage';

const resolver = new Resolver();

export interface ResolverDeps {
  fetcher?: PermissionFetcher;
  store?: KvsAdapter;
  allowDemoActions?: boolean;
}

interface Ctx {
  accountId?: string;
  extension?: { issue?: { key?: string }; content?: { id?: string } };
}

function isDemoAllowed(deps?: ResolverDeps): boolean {
  if (deps?.allowDemoActions !== undefined) return deps.allowDemoActions;
  return process.env.CAPA_DISABLE_DEMO !== 'true';
}

function issueKeyFrom(context: unknown): string {
  const key = (context as Ctx)?.extension?.issue?.key;
  if (!key) throw new ValidationError('No Jira issue in context.');
  return validateIssueKey(key);
}

function hasAnySealedStage(rec: CapaRecord | undefined): boolean {
  return Boolean(rec && rec.nodes.some((n) => n.status !== 'PENDING'));
}

function assertDemoWritable(existing: CapaRecord | undefined, deps?: ResolverDeps): void {
  if (!isDemoAllowed(deps)) {
    throw new PermissionError('Demo actions are disabled in this environment.');
  }
  // Never overwrite or delete a real (non-demo) CAPA that already has sealed evidence or a bound SOP!
  if (existing && !existing.isDemo && (hasAnySealedStage(existing) || existing.sopBinding)) {
    throw new PermissionError(
      'Cannot overwrite or reset a real production CAPA record with demo data.',
    );
  }
}

const STAGE_DEFAULTS = [
  'Field defect reported by customer / dealer network.',
  'Affected batch quarantined and shipments placed on hold.',
  'Root cause confirmed through 8D analysis.',
  'Corrective control locked into the governing SOP.',
  'Effectiveness verified; CAPA formally sealed.',
];

export async function handleGetCapaState(context: unknown, deps?: ResolverDeps): Promise<CapaRecord> {
  const key = issueKeyFrom(context);
  await assertCanBrowseIssue(key, deps?.fetcher);
  return (await loadRecord(key, deps?.store)) ?? createInitialCapaRecord(key);
}

export async function handleAdvanceCapaStage(
  payload: unknown,
  context: unknown,
  deps?: ResolverDeps,
): Promise<CapaRecord> {
  const key = issueKeyFrom(context);
  await assertCanEditIssue(key, deps?.fetcher);
  const actor = actorFromContext(context);
  const p = (payload && typeof payload === 'object' ? payload : {}) as {
    summary?: unknown;
    evidenceRef?: unknown;
    batchId?: unknown;
    productLine?: unknown;
    standard?: unknown;
  };
  const customSummary =
    p.summary !== undefined && String(p.summary).trim().length > 0
      ? validateShortText(p.summary, 'summary', 600)
      : undefined;
  const customEvidence =
    p.evidenceRef !== undefined && String(p.evidenceRef).trim().length > 0
      ? validateShortText(p.evidenceRef, 'evidenceRef', 120)
      : undefined;
  const customBatch =
    p.batchId !== undefined && String(p.batchId).trim().length > 0
      ? validateShortText(p.batchId, 'batchId', 64)
      : undefined;
  const customProductLine =
    p.productLine !== undefined && String(p.productLine).trim().length > 0
      ? validateShortText(p.productLine, 'productLine', 120)
      : undefined;
  const customStandard =
    p.standard === 'ISO 13485' || p.standard === 'IATF 16949' ? p.standard : undefined;

  return updateRecordAtomic(
    key,
    () => createInitialCapaRecord(key),
    (rec) => {
      const idx = rec.nodes.findIndex((n) => n.status === 'PENDING');
      if (idx < 0) return rec;
      const enriched: CapaRecord =
        idx === 0
          ? {
              ...rec,
              batchId: customBatch ?? rec.batchId,
              productLine: customProductLine ?? rec.productLine,
              standard: customStandard ?? rec.standard,
            }
          : rec;
      return advanceRecordStage(enriched, {
        summary: customSummary ?? STAGE_DEFAULTS[idx],
        actor,
        evidenceRef: customEvidence ?? key,
      });
    },
    deps?.store,
  );
}

export async function handleBindConfluenceSop(
  payload: unknown,
  context: unknown,
  deps?: ResolverDeps,
): Promise<CapaRecord> {
  const key = issueKeyFrom(context);
  await assertCanEditIssue(key, deps?.fetcher);
  const actor = actorFromContext(context);

  if (!payload || typeof payload !== 'object') {
    throw new ValidationError('Invalid bindConfluenceSop payload.');
  }
  const p = payload as {
    pageId?: unknown;
    pageTitle?: unknown;
    spaceKey?: unknown;
    baselineText?: unknown;
    invariants?: unknown;
  };

  const pageId = validatePageId(p.pageId);
  const invariants: SafetyInvariant[] = validateInvariants(p.invariants);
  const spaceKey =
    p.spaceKey !== undefined ? validateShortText(p.spaceKey, 'spaceKey', 32, true) : '';

  let pageTitle: string;
  let baselineText: string;

  if (!pageId.startsWith('demo-sop-')) {
    // Enforce Confluence read permission and fetch authoritative real page body when binding real pages
    const page = await assertCanReadConfluencePage(pageId, deps?.fetcher);
    pageTitle =
      p.pageTitle !== undefined && String(p.pageTitle).trim().length > 0
        ? validateShortText(p.pageTitle, 'pageTitle', 200)
        : page.title;
    baselineText =
      p.baselineText !== undefined && String(p.baselineText).trim().length > 0
        ? validateSopText(p.baselineText, 'baselineText')
        : validateSopText(page.bodyStorage, 'baselineText');
  } else {
    pageTitle = validateShortText(p.pageTitle, 'pageTitle', 200);
    baselineText = validateSopText(p.baselineText, 'baselineText');
  }

  return updateRecordAtomic(
    key,
    () => createInitialCapaRecord(key),
    (rec) =>
      bindSopToRecord(rec, {
        pageId,
        pageTitle,
        spaceKey,
        baselineText,
        invariants,
        actor,
      }),
    deps?.store,
  );
}

export async function handleSimulateSopEdit(
  payload: unknown,
  context: unknown,
  deps?: ResolverDeps,
): Promise<CapaRecord> {
  const key = issueKeyFrom(context);
  await assertCanEditIssue(key, deps?.fetcher);
  const actor = actorFromContext(context);

  const existing = await loadRecord(key, deps?.store);
  assertDemoWritable(existing, deps);

  const p = (payload && typeof payload === 'object' ? payload : {}) as {
    modifiedText?: unknown;
  };
  const customText =
    p.modifiedText !== undefined && String(p.modifiedText).trim().length > 0
      ? validateSopText(p.modifiedText, 'modifiedText')
      : undefined;

  return updateRecordAtomic(
    key,
    () => runFactorySimulation(key, 'BRAKE_CALIPER_TORQUE'),
    (rec) => {
      const base = rec.sopBinding ? rec : runFactorySimulation(key, 'BRAKE_CALIPER_TORQUE');
      const scenario: ScenarioId = base.scenarioId ?? 'BRAKE_CALIPER_TORQUE';
      const mut = getDay90RegressionMutation(scenario);
      return applySopEdit(
        base,
        customText ?? mut.modifiedText,
        mut.simulatedDay,
        `${actor} (sim: ${mut.actor})`,
      );
    },
    deps?.store,
  );
}

export async function handleRunFactorySimulation(
  payload: unknown,
  context: unknown,
  deps?: ResolverDeps,
): Promise<CapaRecord> {
  const key = issueKeyFrom(context);
  await assertCanEditIssue(key, deps?.fetcher);

  const existing = await loadRecord(key, deps?.store);
  assertDemoWritable(existing, deps);

  const rawId = (payload && typeof payload === 'object'
    ? (payload as { scenarioId?: unknown }).scenarioId
    : undefined) ?? 'BRAKE_CALIPER_TORQUE';
  const id = validateScenarioId(rawId);
  if (!SCENARIO_PRESETS[id]) throw new ValidationError(`Unknown scenario ${id}`);

  const nextVersion = (existing?.version ?? 0) + 1;
  const rec: CapaRecord = {
    ...runFactorySimulation(key, id),
    version: nextVersion,
    isDemo: true,
  };
  return saveRecord(rec, deps?.store);
}

export async function handleVerifyCryptographicChain(
  context: unknown,
  deps?: ResolverDeps,
) {
  const key = issueKeyFrom(context);
  await assertCanBrowseIssue(key, deps?.fetcher);
  const actor = actorFromContext(context);

  let verification = verifyChainIntegrity([]);
  const record = await updateRecordAtomic(
    key,
    () => createInitialCapaRecord(key),
    (rec) => {
      verification = verifyChainIntegrity(rec.nodes, rec.sopBinding, rec.ledger);
      const now = new Date().toISOString();
      const ledger = appendLedgerEvent(rec.ledger, rec.nodes, {
        type: 'CHAIN_VERIFIED',
        at: now,
        actor,
        simulatedDay: rec.simulatedDay,
        sopPageId: rec.sopBinding?.pageId,
        sopHash: rec.sopBinding?.currentHash,
        invariantsHash: rec.sopBinding?.invariantsHash,
        detail: verification.message,
      });
      const audit = appendAuditLog(rec, {
        at: now,
        actor,
        action: 'VERIFY_CHAIN',
        detail: verification.message,
      });
      return recompute({ ...rec, ledger, ...audit, updatedAt: now });
    },
    deps?.store,
  );
  return { record, verification };
}

export async function handleResetDemoData(
  context: unknown,
  deps?: ResolverDeps,
): Promise<CapaRecord> {
  const key = issueKeyFrom(context);
  await assertCanEditIssue(key, deps?.fetcher);

  const existing = await loadRecord(key, deps?.store);
  assertDemoWritable(existing, deps);

  await deleteRecord(key, deps?.store);
  return createInitialCapaRecord(key);
}

export async function handleGetConfluenceSopGuard(context: unknown, deps?: ResolverDeps) {
  const pageId = (context as Ctx)?.extension?.content?.id;
  const validPageId = pageId ? validatePageId(pageId) : undefined;

  let entry = validPageId ? await loadSopEntry(validPageId, deps?.store) : undefined;
  let isDemoFallback = false;

  if (!entry && isDemoAllowed(deps)) {
    const latest = await loadLatestSopEntry(deps?.store);
    if (latest?.isDemo) {
      entry = latest;
      isDemoFallback = true;
    }
  }

  if (!entry) {
    return {
      protected: false,
      isDemoFallback: false,
      currentPageId: validPageId ?? null,
      accessDenied: false,
    };
  }

  // Enforce Jira issue read permission before disclosing any bound CAPA data in Confluence (P0-5)
  try {
    await assertCanBrowseIssue(entry.issueKey, deps?.fetcher);
  } catch (err) {
    if (err instanceof PermissionError) {
      return {
        protected: true,
        isDemoFallback,
        currentPageId: validPageId ?? null,
        accessDenied: true,
        message: 'This page is linked to a restricted Jira CAPA that you do not have permission to view.',
      };
    }
    throw err;
  }

  const rec = await loadRecord(entry.issueKey, deps?.store);
  return {
    protected: true,
    isDemoFallback,
    currentPageId: validPageId ?? null,
    accessDenied: false,
    issueKey: entry.issueKey,
    binding: rec?.sopBinding ?? entry.binding,
    regressionAlert: rec?.regressionAlert ?? null,
    confidence: rec?.confidence ?? null,
  };
}

/** Allows binding the currently viewed real Confluence page directly to a real Jira CAPA issue (P0-8). */
export async function handleBindCurrentConfluencePage(
  payload: unknown,
  context: unknown,
  deps?: ResolverDeps,
) {
  const pageIdRaw = (context as Ctx)?.extension?.content?.id;
  if (!pageIdRaw) throw new ValidationError('No Confluence page in context.');
  const pageId = validatePageId(pageIdRaw);
  const p = (payload && typeof payload === 'object' ? payload : {}) as {
    issueKey?: unknown;
    preset?: unknown;
  };
  const issueKey = validateIssueKey(p.issueKey);
  const preset = validateScenarioId(p.preset ?? 'BRAKE_CALIPER_TORQUE');

  await assertCanEditIssue(issueKey, deps?.fetcher);
  const page = await assertCanReadConfluencePage(pageId, deps?.fetcher);
  const actor = actorFromContext(context);
  const invariants = SCENARIO_PRESETS[preset].sop.invariants;

  const updated = await updateRecordAtomic(
    issueKey,
    () => createInitialCapaRecord(issueKey),
    (rec) =>
      bindSopToRecord(rec, {
        pageId: page.id,
        pageTitle: page.title,
        spaceKey: page.spaceId ?? '',
        baselineText: page.bodyStorage || page.title,
        invariants,
        actor,
      }),
    deps?.store,
  );

  return {
    protected: true,
    isDemoFallback: false,
    currentPageId: page.id,
    accessDenied: false,
    issueKey,
    binding: updated.sopBinding,
    regressionAlert: updated.regressionAlert,
    confidence: updated.confidence,
  };
}

export async function handleExportAuditCertificate(
  context: unknown,
  deps?: ResolverDeps,
): Promise<{ markdown: string; verification: ReturnType<typeof verifyChainIntegrity>; generatedAt: string }> {
  const key = issueKeyFrom(context);
  await assertCanBrowseIssue(key, deps?.fetcher);
  const rec = (await loadRecord(key, deps?.store)) ?? createInitialCapaRecord(key);
  const verification = verifyChainIntegrity(rec.nodes, rec.sopBinding, rec.ledger);
  const generatedAt = new Date().toISOString();
  const markdown = generateAuditCertificateMarkdown(rec, verification, generatedAt);
  return { markdown, verification, generatedAt };
}

resolver.define('getCapaState', ({ context }) => handleGetCapaState(context));
resolver.define('advanceCapaStage', ({ payload, context }) => handleAdvanceCapaStage(payload, context));
resolver.define('bindConfluenceSop', ({ payload, context }) => handleBindConfluenceSop(payload, context));
resolver.define('simulateSopEdit', ({ payload, context }) => handleSimulateSopEdit(payload, context));
resolver.define('runFactorySimulation', ({ payload, context }) => handleRunFactorySimulation(payload, context));
resolver.define('verifyCryptographicChain', ({ context }) => handleVerifyCryptographicChain(context));
resolver.define('resetDemoData', ({ context }) => handleResetDemoData(context));
resolver.define('getConfluenceSopGuard', ({ context }) => handleGetConfluenceSopGuard(context));
resolver.define('bindCurrentConfluencePage', ({ payload, context }) =>
  handleBindCurrentConfluencePage(payload, context),
);
resolver.define('exportAuditCertificate', ({ context }) => handleExportAuditCertificate(context));

export const handler = resolver.getDefinitions();
