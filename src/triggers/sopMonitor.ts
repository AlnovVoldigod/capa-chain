import { asApp, route } from '@forge/api';
import { Queue } from '@forge/events';
import { appendLedgerEvent, verifyChainIntegrity } from '../engine/cryptoSeal';
import { appendAuditLog, applySopEdit, recompute } from '../engine/factorySimulator';
import type { CapaRecord, RegressionAlert } from '../engine/types';
import {
  listRegisteredSopPageIds,
  loadRecord,
  loadSopEntry,
  updateRecordAtomic,
  type KvsAdapter,
} from '../storage/capaStorage';

export const SOP_AUDIT_QUEUE_KEY = 'capa-sop-audit-queue';

export type SopQueueJob = {
  [key: string]: string | undefined;
  kind: 'PAGE_UPDATED' | 'SCHEDULED_AUDIT';
  pageId?: string;
  actor?: string;
};

export interface AppConfluenceFetcher {
  fetchPageStorage(pageId: string): Promise<{ ok: boolean; status: number; bodyStorage: string; title?: string }>;
}

export interface AppJiraCommenter {
  postRegressionComment(issueKey: string, adfDoc: Record<string, unknown>): Promise<{ ok: boolean; status: number }>;
}

const defaultConfluenceFetcher: AppConfluenceFetcher = {
  async fetchPageStorage(pageId: string) {
    const res = await asApp().requestConfluence(
      route`/wiki/api/v2/pages/${pageId}?body-format=storage`,
      { headers: { Accept: 'application/json' } },
    );
    if (!res.ok) return { ok: false, status: res.status, bodyStorage: '' };
    const data = (await res.json()) as { title?: string; body?: { storage?: { value?: string } } };
    return {
      ok: true,
      status: res.status,
      title: data.title,
      bodyStorage: data.body?.storage?.value ?? '',
    };
  },
};

const defaultJiraCommenter: AppJiraCommenter = {
  async postRegressionComment(issueKey: string, adfDoc: Record<string, unknown>) {
    const res = await asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ body: adfDoc }),
    });
    return { ok: res.ok, status: res.status };
  },
};

/** Builds an Atlassian Document Format (ADF) comment alerting the Jira issue Activity stream on live SOP regression. */
export function buildRegressionAdfComment(
  record: CapaRecord,
  alert: RegressionAlert,
): Record<string, unknown> {
  const violationItems = alert.violations.map((v) => ({
    type: 'listItem',
    content: [
      {
        type: 'paragraph',
        content: [
          { type: 'text', text: `[${v.severity}] ${v.label}: `, marks: [{ type: 'strong' }] },
          { type: 'text', text: `${v.reason} (Locked: "${v.expectedClause}")` },
        ],
      },
    ],
  }));

  const baselinePrefix = record.sopBinding?.baselineHash.slice(0, 8) ?? 'unknown';
  const currentPrefix = record.sopBinding?.currentHash.slice(0, 8) ?? 'unknown';

  return {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'panel',
        attrs: { panelType: 'error' },
        content: [
          {
            type: 'paragraph',
            content: [
              {
                type: 'text',
                text: `CAPA-Chain 365-Day SOP Regression Detected (${alert.severity})`,
                marks: [{ type: 'strong' }],
              },
            ],
          },
          {
            type: 'paragraph',
            content: [
              {
                type: 'text',
                text: `Protected SOP "${alert.sopPageTitle}" (Page ID: ${alert.sopPageId}) was edited and violated ${alert.violations.length} locked safety invariant(s). Line Confidence dropped to ${record.confidence.score}% (${record.confidence.integrityStatus}). Hash changed: ${baselinePrefix} -> ${currentPrefix}.`,
              },
            ],
          },
        ],
      },
      {
        type: 'bulletList',
        content: violationItems,
      },
      {
        type: 'paragraph',
        content: [
          { type: 'text', text: 'Recommended Action: ', marks: [{ type: 'strong' }] },
          { type: 'text', text: alert.recommendedAction },
        ],
      },
    ],
  };
}

function getQueue() {
  return new Queue({ key: SOP_AUDIT_QUEUE_KEY });
}

/**
 * Product Trigger (`avi:confluence:updated:page`):
 * Fires whenever a Confluence page is edited. If the page is bound to an active CAPA seal,
 * enqueues an asynchronous verification job so heavy parsing never blocks or times out.
 */
export async function onConfluencePageUpdated(
  event: { content?: { id?: string }; atlassianId?: string },
  _context?: unknown,
  deps?: { store?: KvsAdapter; pushJob?: (job: SopQueueJob) => Promise<void> },
): Promise<{ queued: boolean; pageId?: string }> {
  const pageId = event?.content?.id;
  if (!pageId || typeof pageId !== 'string') return { queued: false };

  const entry = await loadSopEntry(pageId, deps?.store);
  if (!entry) return { queued: false, pageId };

  const job: SopQueueJob = {
    kind: 'PAGE_UPDATED',
    pageId,
    actor: event.atlassianId ? `account:${event.atlassianId}` : 'confluence:trigger',
  };
  if (deps?.pushJob) {
    await deps.pushJob(job);
  } else {
    await getQueue().push({ body: job });
  }
  return { queued: true, pageId };
}

/**
 * Scheduled Trigger (`interval: day`):
 * Runs every day over a 365+ day horizon to re-verify SHA-256 chain integrity
 * and re-check live Confluence SOPs against locked safety invariants.
 */
export async function onDailyLongHorizonAudit(
  _event?: unknown,
  _context?: unknown,
  deps?: { store?: KvsAdapter; pushJob?: (job: SopQueueJob) => Promise<void> },
): Promise<{ queuedJobs: number }> {
  const pageIds = await listRegisteredSopPageIds(deps?.store);
  if (pageIds.length === 0) return { queuedJobs: 0 };

  const job: SopQueueJob = { kind: 'SCHEDULED_AUDIT', actor: 'system:daily-audit' };
  if (deps?.pushJob) {
    await deps.pushJob(job);
  } else {
    await getQueue().push({ body: job });
  }
  return { queuedJobs: 1 };
}

/**
 * Async Events Consumer (`capa-sop-audit-queue`):
 * Fetches real Confluence storage XHTML via `asApp()`, normalizes to canonical text,
 * evaluates deterministic safety invariants, atomically records any regression, and
 * posts an automated ADF Safety Alert comment onto the bound Jira CAPA issue.
 */
export async function processSopAuditQueue(
  event: { body?: SopQueueJob },
  _context?: unknown,
  deps?: {
    store?: KvsAdapter;
    confluence?: AppConfluenceFetcher;
    jira?: AppJiraCommenter;
  },
): Promise<{ processed: number; regressionsFound: number; commentsPosted: number }> {
  const job = event?.body;
  if (!job) return { processed: 0, regressionsFound: 0, commentsPosted: 0 };

  const confluence = deps?.confluence ?? defaultConfluenceFetcher;
  const jira = deps?.jira ?? defaultJiraCommenter;
  const pageIds =
    job.kind === 'PAGE_UPDATED' && job.pageId
      ? [job.pageId]
      : await listRegisteredSopPageIds(deps?.store);

  let processed = 0;
  let regressionsFound = 0;
  let commentsPosted = 0;

  for (const pageId of pageIds) {
    const entry = await loadSopEntry(pageId, deps?.store);
    if (!entry) continue;

    const isSyntheticDemoPage = entry.isDemo || pageId.startsWith('demo-sop-');
    const existing = await loadRecord(entry.issueKey, deps?.store);
    if (!existing) continue;

    if (isSyntheticDemoPage && job.kind === 'SCHEDULED_AUDIT') {
      const now = new Date().toISOString();
      const verification = verifyChainIntegrity(existing.nodes, existing.sopBinding, existing.ledger);
      await updateRecordAtomic(
        entry.issueKey,
        () => existing,
        (cur) => {
          const ledger = appendLedgerEvent(cur.ledger, cur.nodes, {
            type: 'SCHEDULED_AUDIT',
            at: now,
            actor: job.actor ?? 'system:daily-audit',
            simulatedDay: cur.simulatedDay,
            sopPageId: pageId,
            sopHash: cur.sopBinding?.currentHash,
            invariantsHash: cur.sopBinding?.invariantsHash,
            detail: verification.message,
          });
          const audit = appendAuditLog(cur, {
            at: now,
            actor: job.actor ?? 'system:daily-audit',
            action: 'DAILY_AUDIT',
            detail: verification.message,
          });
          return recompute({ ...cur, ledger, ...audit, updatedAt: now });
        },
        deps?.store,
      );
      processed++;
      continue;
    }

    if (isSyntheticDemoPage) continue;

    const fetched = await confluence.fetchPageStorage(pageId);
    if (!fetched.ok) continue;

    const previousAlertId = existing.regressionAlert?.id;
    const now = new Date().toISOString();
    const updated = await updateRecordAtomic(
      entry.issueKey,
      () => existing,
      (cur) => {
        const daysElapsed = Math.max(
          cur.simulatedDay,
          Math.floor((Date.parse(now) - Date.parse(cur.createdAt)) / 86_400_000),
        );
        return applySopEdit(
          cur,
          fetched.bodyStorage,
          daysElapsed,
          job.actor ?? 'confluence:trigger',
          now,
        );
      },
      deps?.store,
    );
    processed++;
    if (updated.regressionAlert) {
      regressionsFound++;
      // Post automated ADF alert comment to Jira when a new/changed regression is detected
      if (updated.regressionAlert.id !== previousAlertId) {
        try {
          const adf = buildRegressionAdfComment(updated, updated.regressionAlert);
          const posted = await jira.postRegressionComment(entry.issueKey, adf);
          if (posted.ok) commentsPosted++;
        } catch {
          // Do not fail durable KVS persistence if Jira comment delivery encounters a transient error
        }
      }
    }
  }

  return { processed, regressionsFound, commentsPosted };
}
