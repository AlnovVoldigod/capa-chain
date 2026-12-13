import type { CapaRecord, ChainVerificationResult } from './types';

/**
 * Generates an auditor-ready ISO 13485 / IATF 16949 Chain-of-Custody &
 * Cryptographic Audit Readiness Certificate in Markdown (100% deterministic).
 */
export function generateAuditCertificateMarkdown(
  record: CapaRecord,
  verification: ChainVerificationResult,
  generatedAt = new Date().toISOString(),
): string {
  const headNode = [...record.nodes].reverse().find((n) => n.status !== 'PENDING');
  const headLedger = record.ledger[record.ledger.length - 1];
  const chainHeadHash = headLedger?.hash ?? headNode?.hash ?? 'NONE';

  const lines: string[] = [
    `# CAPA-Chain Cryptographic Audit Certificate`,
    ``,
    `- **Generated At:** ${generatedAt}`,
    `- **Jira CAPA Issue:** ${record.issueKey}`,
    `- **Batch ID:** ${record.batchId}`,
    `- **Product Line:** ${record.productLine}`,
    `- **Regulatory Standard:** ${record.standard}`,
    `- **Line Confidence Score:** ${record.confidence.score}% (${record.confidence.level})`,
    `- **Integrity Status:** ${record.confidence.integrityStatus}`,
    `- **SHA-256 Verification:** ${verification.valid ? 'PASSED' : 'FAILED'} (${verification.message})`,
    `- **Chain Head SHA-256:** \`${chainHeadHash}\``,
    `- **Record Version:** v${record.version} (Schema v${record.schemaVersion})`,
    ``,
    `## 1. Five-Stage Cryptographic Safety Lineage`,
    `| # | Stage | Status | Actor | Evidence | SHA-256 Seal |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- |`,
  ];

  record.nodes.forEach((n, idx) => {
    lines.push(
      `| ${idx + 1} | ${n.label} | ${n.status} | ${n.actor || '-'} | ${n.evidenceRef || '-'} | \`${n.hash ? n.hash.slice(0, 12) : 'PENDING'}\` |`,
    );
  });

  lines.push(``, `## 2. Bound Confluence SOP & Locked Safety Invariants`);
  if (record.sopBinding) {
    lines.push(
      `- **SOP Title:** ${record.sopBinding.pageTitle}`,
      `- **Confluence Page ID:** \`${record.sopBinding.pageId}\``,
      `- **Baseline SHA-256:** \`${record.sopBinding.baselineHash}\``,
      `- **Current SHA-256:** \`${record.sopBinding.currentHash}\``,
      `- **Invariants Seal SHA-256:** \`${record.sopBinding.invariantsHash}\``,
      ``,
      `### Locked Safety Invariants`,
    );
    for (const inv of record.sopBinding.invariants) {
      lines.push(`- **[${inv.severity}] ${inv.label} (\`${inv.id}\`):** ${inv.expectedClause}`);
    }
  } else {
    lines.push(`- *No Confluence SOP bound yet.*`);
  }

  if (record.regressionAlert) {
    lines.push(
      ``,
      `## 3. Active Safety Regression Alert`,
      `- **Alert ID:** \`${record.regressionAlert.id}\``,
      `- **Severity:** ${record.regressionAlert.severity}`,
      `- **Detected At:** ${record.regressionAlert.detectedAt} (Day ${record.regressionAlert.simulatedDay})`,
    );
    for (const v of record.regressionAlert.violations) {
      lines.push(`- **[${v.severity}] ${v.label}:** ${v.reason} *(Locked: "${v.expectedClause}")*`);
    }
    lines.push(`- **Recommended Action:** ${record.regressionAlert.recommendedAction}`);
  }

  lines.push(``, `## 4. Append-Only Cryptographic Ledger (${record.ledger.length} event(s))`);
  if (record.ledger.length === 0) {
    lines.push(`- *No post-seal ledger events recorded yet.*`);
  } else {
    for (const evt of record.ledger.slice(-15)) {
      lines.push(
        `- \`${evt.hash.slice(0, 10)}\` **${evt.type}** (Day ${evt.simulatedDay}, ${evt.at.slice(0, 10)}, ${evt.actor}) — ${evt.detail}`,
      );
    }
  }

  if (record.archivedAuditCount > 0) {
    lines.push(
      ``,
      `> Archived Audit Ring Digest: ${record.archivedAuditCount} evicted audit entries folded into SHA-256 \`${record.archivedAuditHash.slice(0, 16)}\`.`,
    );
  }

  return lines.join('\n');
}
