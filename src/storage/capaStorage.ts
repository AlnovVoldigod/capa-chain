import { asApp, route } from '@forge/api';
import { kvs } from '@forge/kvs';
import { GENESIS_HASH, hashInvariants, hashText } from '../engine/cryptoSeal';
import { MAX_AUDIT_ENTRIES, MAX_LEDGER_ENTRIES, recompute } from '../engine/factorySimulator';
import { MAX_EXCERPT_LENGTH } from '../engine/regressionEngine';
import type { CapaRecord, SopBinding } from '../engine/types';

export interface SopIndexEntry {
  issueKey: string;
  pageId: string;
  pageTitle: string;
  isDemo: boolean;
  binding: SopBinding;
}

export interface KvsAdapter {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
}

const ISSUE_PREFIX = 'capa:issue:';
const JIRA_PROPERTY_KEY = 'capa-chain-state';

/**
 * Cross-product shared persistence adapter:
 * - Stores `capa:issue:<issueKey>` inside Jira Issue Properties (`/rest/api/3/issue/{key}/properties/capa-chain-state`)
 *   so BOTH Jira and Confluence installations (and Confluence product triggers) share one single source of truth!
 * - Stores lightweight SOP page index keys (`capa:sop:*`, `capa:sop-registry`) in `@forge/kvs`.
 */
const defaultStore: KvsAdapter = {
  async get(key: string) {
    if (key.startsWith(ISSUE_PREFIX)) {
      const issueKey = key.slice(ISSUE_PREFIX.length);
      const res = await asApp().requestJira(
        route`/rest/api/3/issue/${issueKey}/properties/${JIRA_PROPERTY_KEY}`,
        { headers: { Accept: 'application/json' } },
      );
      if (res.status === 404) return undefined;
      if (!res.ok) {
        throw new Error(`Failed to read CAPA state from Jira issue ${issueKey} (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as { value?: unknown };
      return data?.value;
    }
    return kvs.get(key);
  },

  async set(key: string, value: unknown) {
    if (key.startsWith(ISSUE_PREFIX)) {
      const issueKey = key.slice(ISSUE_PREFIX.length);
      const res = await asApp().requestJira(
        route`/rest/api/3/issue/${issueKey}/properties/${JIRA_PROPERTY_KEY}`,
        {
          method: 'PUT',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(value),
        },
      );
      if (!res.ok) {
        throw new Error(`Failed to persist CAPA state to Jira issue ${issueKey} (HTTP ${res.status}).`);
      }
      return;
    }
    await kvs.set(key, value);
  },

  async delete(key: string) {
    if (key.startsWith(ISSUE_PREFIX)) {
      const issueKey = key.slice(ISSUE_PREFIX.length);
      const res = await asApp().requestJira(
        route`/rest/api/3/issue/${issueKey}/properties/${JIRA_PROPERTY_KEY}`,
        { method: 'DELETE' },
      );
      if (!res.ok && res.status !== 404) {
        throw new Error(`Failed to clear CAPA state on Jira issue ${issueKey} (HTTP ${res.status}).`);
      }
      return;
    }
    await kvs.delete(key);
  },
};

const issueKeyOf = (issueKey: string) => `${ISSUE_PREFIX}${issueKey}`;
const sopKeyOf = (pageId: string) => `capa:sop:${pageId}`;
const LATEST_SOP = 'capa:latest-sop';
const SOP_REGISTRY = 'capa:sop-registry';
const MAX_REGISTRY_SIZE = 100;
const MAX_RETRIES = 3;

export class ConcurrencyError extends Error {
  readonly code = 'CONFLICT' as const;
  constructor(message: string) {
    super(message);
    this.name = 'ConcurrencyError';
  }
}

/** Upgrades legacy v1 records cleanly to schemaVersion 2 without crashing cold-start reads. */
export function migrateRecord(raw: unknown): CapaRecord | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const r = raw as Record<string, unknown>;
  if (typeof r.issueKey !== 'string' || !Array.isArray(r.nodes)) return undefined;

  let sopBinding: SopBinding | null = null;
  if (r.sopBinding && typeof r.sopBinding === 'object') {
    const sb = r.sopBinding as Record<string, unknown>;
    const invariants = Array.isArray(sb.invariants) ? sb.invariants : [];
    const baselineText = typeof sb.baselineText === 'string' ? sb.baselineText : '';
    const currentRaw =
      typeof sb.currentExcerpt === 'string'
        ? sb.currentExcerpt
        : typeof sb.currentText === 'string'
          ? sb.currentText
          : baselineText;
    sopBinding = {
      pageId: String(sb.pageId ?? ''),
      pageTitle: String(sb.pageTitle ?? ''),
      spaceKey: String(sb.spaceKey ?? ''),
      boundIssueKey: String(sb.boundIssueKey ?? r.issueKey),
      baselineText,
      currentExcerpt:
        currentRaw.length > MAX_EXCERPT_LENGTH ? `${currentRaw.slice(0, MAX_EXCERPT_LENGTH)}…` : currentRaw,
      baselineHash: typeof sb.baselineHash === 'string' ? sb.baselineHash : hashText(baselineText),
      currentHash: typeof sb.currentHash === 'string' ? sb.currentHash : hashText(currentRaw),
      invariantsHash: typeof sb.invariantsHash === 'string' ? sb.invariantsHash : hashInvariants(invariants),
      invariants,
      boundAt: String(sb.boundAt ?? r.createdAt ?? new Date().toISOString()),
      lastCheckedAt: String(sb.lastCheckedAt ?? r.updatedAt ?? new Date().toISOString()),
    };
  }

  const auditLog = Array.isArray(r.auditLog) ? r.auditLog.slice(-MAX_AUDIT_ENTRIES) : [];
  const ledger = Array.isArray(r.ledger) ? r.ledger.slice(-MAX_LEDGER_ENTRIES) : [];
  const migrated: CapaRecord = {
    schemaVersion: 2,
    version: typeof r.version === 'number' && Number.isFinite(r.version) ? r.version : 1,
    isDemo: typeof r.isDemo === 'boolean' ? r.isDemo : Boolean(r.scenarioId),
    issueKey: r.issueKey,
    batchId: String(r.batchId ?? 'UNASSIGNED'),
    productLine: String(r.productLine ?? 'Unspecified production line'),
    standard: r.standard === 'ISO 13485' ? 'ISO 13485' : 'IATF 16949',
    scenarioId: r.scenarioId as CapaRecord['scenarioId'],
    simulatedDay: typeof r.simulatedDay === 'number' ? r.simulatedDay : 0,
    nodes: r.nodes as CapaRecord['nodes'],
    sopBinding,
    regressionAlert: (r.regressionAlert as CapaRecord['regressionAlert']) ?? null,
    confidence: r.confidence as CapaRecord['confidence'],
    ledger,
    auditLog,
    archivedAuditCount: typeof r.archivedAuditCount === 'number' ? r.archivedAuditCount : 0,
    archivedAuditHash: typeof r.archivedAuditHash === 'string' ? r.archivedAuditHash : GENESIS_HASH,
    createdAt: String(r.createdAt ?? new Date().toISOString()),
    updatedAt: String(r.updatedAt ?? new Date().toISOString()),
  };
  return recompute(migrated);
}

/** Ensures stored Jira Issue Property stays well below 32 KB even over 365+ days of daily audits. */
function enforceStorageBounds(record: CapaRecord): CapaRecord {
  const auditLog =
    record.auditLog.length > MAX_AUDIT_ENTRIES
      ? record.auditLog.slice(-MAX_AUDIT_ENTRIES)
      : record.auditLog;
  const ledger =
    record.ledger.length > MAX_LEDGER_ENTRIES
      ? record.ledger.slice(-MAX_LEDGER_ENTRIES)
      : record.ledger;
  return { ...record, auditLog, ledger };
}

export async function loadRecord(
  issueKey: string,
  store: KvsAdapter = defaultStore,
): Promise<CapaRecord | undefined> {
  return migrateRecord(await store.get(issueKeyOf(issueKey)));
}

export async function saveRecord(
  record: CapaRecord,
  store: KvsAdapter = defaultStore,
): Promise<CapaRecord> {
  const bounded = enforceStorageBounds(record);
  await store.set(issueKeyOf(bounded.issueKey), bounded);
  if (bounded.sopBinding) {
    const entry: SopIndexEntry = {
      issueKey: bounded.issueKey,
      pageId: bounded.sopBinding.pageId,
      pageTitle: bounded.sopBinding.pageTitle,
      isDemo: bounded.isDemo,
      binding: bounded.sopBinding,
    };
    await store.set(sopKeyOf(bounded.sopBinding.pageId), entry);
    await store.set(LATEST_SOP, bounded.sopBinding.pageId);
    await registerSopPageId(bounded.sopBinding.pageId, store);
  }
  return bounded;
}

/**
 * Optimistic concurrency read-modify-write wrapper (P1-6):
 * Checks record.version before writing and retries up to 3 times if a concurrent writer won.
 */
export async function updateRecordAtomic(
  issueKey: string,
  init: () => CapaRecord,
  mutator: (current: CapaRecord) => CapaRecord,
  store: KvsAdapter = defaultStore,
): Promise<CapaRecord> {
  for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
    const existing = await loadRecord(issueKey, store);
    const expectedVersion = existing?.version ?? 0;
    const base = existing ?? init();
    const mutated = mutator(base);
    const next: CapaRecord = {
      ...mutated,
      schemaVersion: 2,
      version: expectedVersion + 1,
    };
    const latestBeforeWrite = await loadRecord(issueKey, store);
    const currentVersion = latestBeforeWrite?.version ?? 0;
    if (currentVersion !== expectedVersion) {
      if (attempt === MAX_RETRIES) {
        throw new ConcurrencyError(
          `Concurrent modification detected on ${issueKey} (expected v${expectedVersion}, found v${currentVersion}). Please retry.`,
        );
      }
      continue;
    }
    return saveRecord(next, store);
  }
  throw new ConcurrencyError(`Failed to save ${issueKey} after ${MAX_RETRIES} attempts.`);
}

export async function deleteRecord(
  issueKey: string,
  store: KvsAdapter = defaultStore,
): Promise<void> {
  const rec = await loadRecord(issueKey, store);
  if (rec?.sopBinding) {
    await store.delete(sopKeyOf(rec.sopBinding.pageId));
    const latest = (await store.get(LATEST_SOP)) as string | undefined;
    if (latest === rec.sopBinding.pageId) await store.delete(LATEST_SOP);
    await unregisterSopPageId(rec.sopBinding.pageId, store);
  }
  await store.delete(issueKeyOf(issueKey));
}

export async function loadSopEntry(
  pageId: string,
  store: KvsAdapter = defaultStore,
): Promise<SopIndexEntry | undefined> {
  return (await store.get(sopKeyOf(pageId))) as SopIndexEntry | undefined;
}

export async function loadLatestSopEntry(
  store: KvsAdapter = defaultStore,
): Promise<SopIndexEntry | undefined> {
  const id = (await store.get(LATEST_SOP)) as string | undefined;
  return id ? loadSopEntry(id, store) : undefined;
}

export async function listRegisteredSopPageIds(
  store: KvsAdapter = defaultStore,
): Promise<string[]> {
  const list = (await store.get(SOP_REGISTRY)) as unknown;
  return Array.isArray(list) ? list.filter((x): x is string => typeof x === 'string') : [];
}

async function registerSopPageId(pageId: string, store: KvsAdapter): Promise<void> {
  const list = await listRegisteredSopPageIds(store);
  if (list.includes(pageId)) return;
  const next = [...list, pageId].slice(-MAX_REGISTRY_SIZE);
  await store.set(SOP_REGISTRY, next);
}

async function unregisterSopPageId(pageId: string, store: KvsAdapter): Promise<void> {
  const list = await listRegisteredSopPageIds(store);
  const next = list.filter((id) => id !== pageId);
  if (next.length !== list.length) {
    await store.set(SOP_REGISTRY, next);
  }
}
