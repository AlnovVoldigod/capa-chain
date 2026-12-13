import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  Code,
  CodeBlock,
  Heading,
  Inline,
  Label,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  Textfield,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import type { CapaRecord, ChainVerificationResult, LineageNode } from '../engine/types';

type LozengeAppearance = 'success' | 'removed' | 'moved' | 'inprogress' | 'default';

interface VerifyResponse {
  record: CapaRecord;
  verification: ChainVerificationResult;
}

interface CertificateResponse {
  markdown: string;
  verification: ChainVerificationResult;
  generatedAt: string;
}

const scoreAppearance = (s: number): LozengeAppearance => (s >= 80 ? 'success' : s >= 50 ? 'moved' : 'removed');
const nodeAppearance = (s: LineageNode['status']): LozengeAppearance =>
  s === 'SEALED' ? 'success' : s === 'COMPROMISED' ? 'removed' : 'default';

const integrityLabel: Record<string, string> = {
  SEALED: 'SEALED',
  IN_PROGRESS: 'IN PROGRESS',
  TAMPERED: 'TAMPERED',
  REGRESSION_DETECTED: 'REGRESSION DETECTED',
};

async function callResolver<T>(fn: string, payload?: Record<string, unknown>): Promise<T> {
  const result = await invoke(fn, payload);
  return result as unknown as T;
}

const App = () => {
  const [rec, setRec] = useState<CapaRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [verification, setVerification] = useState<ChainVerificationResult | null>(null);
  const [certificate, setCertificate] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Real engineer non-hardcoded stage form state
  const [batchInput, setBatchInput] = useState('');
  const [summaryInput, setSummaryInput] = useState('');
  const [evidenceInput, setEvidenceInput] = useState('');

  const runRecordAction = useCallback(async (fn: string, payload?: Record<string, unknown>) => {
    setBusy(true);
    setError(null);
    try {
      const next = await callResolver<CapaRecord>(fn, payload);
      setRec(next);
      setVerification(null);
      setCertificate(null);
      if (fn === 'advanceCapaStage') {
        setSummaryInput('');
        setEvidenceInput('');
      }
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  }, []);

  const runVerifyChain = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await callResolver<VerifyResponse>('verifyCryptographicChain');
      setRec(res.record);
      setVerification(res.verification);
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  }, []);

  const runExportCertificate = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await callResolver<CertificateResponse>('exportAuditCertificate');
      setCertificate(res.markdown);
      setVerification(res.verification);
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void runRecordAction('getCapaState');
  }, [runRecordAction]);

  if (!rec) {
    return error ? (
      <SectionMessage appearance="error" title="Unable to load CAPA-Chain">
        <Text>{error}</Text>
      </SectionMessage>
    ) : (
      <Spinner />
    );
  }

  const c = rec.confidence;
  const nextPending = rec.nodes.findIndex((n) => n.status === 'PENDING');
  const recentLedger = rec.ledger.slice(-10).reverse();

  return (
    <Stack space="space.200">
      <Stack space="space.100">
        <Inline space="space.100" alignBlock="center">
          <Heading size="medium">CAPA-Chain Safety Lineage</Heading>
          <Lozenge appearance={scoreAppearance(c.score)} isBold>{`Line Confidence ${c.score}%`}</Lozenge>
          <Lozenge
            appearance={
              c.integrityStatus === 'SEALED'
                ? 'success'
                : c.integrityStatus === 'IN_PROGRESS'
                  ? 'inprogress'
                  : 'removed'
            }
          >
            {integrityLabel[c.integrityStatus] ?? c.integrityStatus}
          </Lozenge>
          {rec.isDemo && <Lozenge appearance="moved">DEMO SIM</Lozenge>}
        </Inline>
        <ProgressBar
          ariaLabel="Production Line Confidence"
          value={c.score / 100}
          appearance={c.score >= 80 ? 'success' : 'default'}
        />
        <Inline space="space.100">
          <Text>
            Batch: <Strong>{rec.batchId}</Strong>
          </Text>
          <Lozenge>{rec.standard}</Lozenge>
          <Text>{rec.productLine}</Text>
          <Text>{`Day ${rec.simulatedDay} · v${rec.version}`}</Text>
        </Inline>
      </Stack>

      <ButtonGroup>
        <Button
          appearance="primary"
          isDisabled={busy}
          onClick={() => runRecordAction('runFactorySimulation', { scenarioId: 'BRAKE_CALIPER_TORQUE' })}
        >
          Run 60-Day Brake Sim
        </Button>
        <Button
          isDisabled={busy}
          onClick={() => runRecordAction('runFactorySimulation', { scenarioId: 'EV_BATTERY_THERMAL' })}
        >
          Run 60-Day EV Battery Sim
        </Button>
        <Button
          appearance="warning"
          isDisabled={busy}
          onClick={() => runRecordAction('simulateSopEdit')}
        >
          Trigger Day-90 SOP Regression
        </Button>
        <Button isDisabled={busy} onClick={runVerifyChain}>
          Verify SHA-256 Chain
        </Button>
        <Button appearance="subtle" isDisabled={busy} onClick={() => runRecordAction('resetDemoData')}>
          Reset
        </Button>
      </ButtonGroup>

      {error && (
        <SectionMessage appearance="error" title="Action blocked or failed">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {verification && (
        <SectionMessage
          appearance={verification.valid ? 'success' : 'error'}
          title={verification.valid ? 'Cryptographic Chain Verified' : 'Chain Integrity FAILED'}
        >
          <Text>{verification.message}</Text>
        </SectionMessage>
      )}

      {rec.regressionAlert && (
        <SectionMessage appearance="error" title="365-Day SOP Regression Detected">
          <Text>
            <Strong>{rec.regressionAlert.sopPageTitle}</Strong> was edited on day{' '}
            {rec.regressionAlert.simulatedDay} and weakens {rec.regressionAlert.violations.length}{' '}
            locked safety invariant(s).
          </Text>
          {rec.regressionAlert.violations.map((v) => (
            <Stack key={v.invariantId} space="space.050">
              <Text>
                <Strong>{v.label}</Strong> ({v.severity}) — {v.reason}
              </Text>
              <Text>Locked: {v.expectedClause}</Text>
              <Text>Observed: {v.observedExcerpt}</Text>
            </Stack>
          ))}
          <Text>{rec.regressionAlert.recommendedAction}</Text>
        </SectionMessage>
      )}

      <Tabs id="capa-chain-tabs">
        <TabList>
          <Tab>{`Safety Lineage (${c.completedStages}/${c.totalStages})`}</Tab>
          <Tab>{rec.sopBinding ? 'Bound SOP Guard' : 'SOP Guard (Unbound)'}</Tab>
          <Tab>{`Audit Ledger & Certificate (${rec.ledger.length})`}</Tab>
        </TabList>

        <TabPanel>
          <Stack space="space.150">
            {rec.nodes.map((n, i) => (
              <Box
                key={n.stage}
                padding="space.150"
                xcss={{
                  borderStyle: 'solid',
                  borderWidth: 'border.width',
                  borderColor: 'color.border',
                }}
              >
                <Stack space="space.100">
                  <Inline space="space.100" alignBlock="center">
                    <Strong>{`${i + 1}. ${n.label}`}</Strong>
                    <Lozenge appearance={nodeAppearance(n.status)}>{n.status}</Lozenge>
                    {n.hash && <Code>{n.hash.slice(0, 8)}</Code>}
                  </Inline>
                  {n.status !== 'PENDING' && (
                    <>
                      <Text>{n.summary}</Text>
                      <Text>{`${n.actor} · ${n.timestamp.slice(0, 10)} · ${n.evidenceRef}`}</Text>
                    </>
                  )}
                  {i === nextPending && (
                    <Stack space="space.100">
                      {i === 0 && (
                        <>
                          <Label labelFor="capa-batch-id">Batch ID (optional)</Label>
                          <Textfield
                            id="capa-batch-id"
                            name="batchId"
                            placeholder="e.g. BC-2026-14"
                            value={batchInput}
                            onChange={(e) => setBatchInput(e.target.value)}
                          />
                        </>
                      )}
                      <Label labelFor="capa-stage-summary">Stage Evidence Summary</Label>
                      <Textfield
                        id="capa-stage-summary"
                        name="summary"
                        placeholder="Enter real engineering findings (or leave blank for standard template)"
                        value={summaryInput}
                        onChange={(e) => setSummaryInput(e.target.value)}
                      />
                      <Label labelFor="capa-evidence-ref">Evidence Reference ID</Label>
                      <Textfield
                        id="capa-evidence-ref"
                        name="evidenceRef"
                        placeholder="e.g. 8D-REPORT-502 / QH-2026-14"
                        value={evidenceInput}
                        onChange={(e) => setEvidenceInput(e.target.value)}
                      />
                      <Button
                        appearance="primary"
                        isDisabled={busy}
                        onClick={() =>
                          runRecordAction('advanceCapaStage', {
                            batchId: i === 0 ? batchInput : undefined,
                            summary: summaryInput,
                            evidenceRef: evidenceInput,
                          })
                        }
                      >
                        {`Seal Stage ${i + 1} with SHA-256`}
                      </Button>
                    </Stack>
                  )}
                </Stack>
              </Box>
            ))}
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.150">
            {rec.sopBinding ? (
              <>
                <Text>
                  <Strong>{rec.sopBinding.pageTitle}</Strong> (Page ID:{' '}
                  <Code>{rec.sopBinding.pageId}</Code>)
                </Text>
                <Text>
                  Baseline <Code>{rec.sopBinding.baselineHash.slice(0, 8)}</Code> → Current{' '}
                  <Code>{rec.sopBinding.currentHash.slice(0, 8)}</Code> · Invariants Seal{' '}
                  <Code>{rec.sopBinding.invariantsHash.slice(0, 8)}</Code>
                </Text>
                <Heading size="small">Locked Safety Invariants</Heading>
                {rec.sopBinding.invariants.map((inv) => (
                  <Text key={inv.id}>{`🔒 [${inv.severity}] ${inv.label}: ${inv.expectedClause}`}</Text>
                ))}
              </>
            ) : (
              <SectionMessage appearance="information" title="No Confluence SOP bound yet">
                <Text>
                  Open any Confluence SOP page and click CAPA-Chain SOP Guard in the byline to bind it
                  to {rec.issueKey}, or run a 60-Day Factory Simulation above.
                </Text>
              </SectionMessage>
            )}
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.150">
            <Stack space="space.050">
              <Heading size="small">Confidence Score Rationale</Heading>
              {c.rationale.map((r, i) => (
                <Text key={i}>{r}</Text>
              ))}
            </Stack>

            <Stack space="space.050">
              <Heading size="small">Append-Only Cryptographic Ledger</Heading>
              {recentLedger.length === 0 ? (
                <Text>No post-seal ledger events recorded yet.</Text>
              ) : (
                recentLedger.map((evt) => (
                  <Text key={evt.id}>
                    <Code>{evt.hash.slice(0, 8)}</Code> <Strong>{evt.type}</Strong> (Day{' '}
                    {evt.simulatedDay}) — {evt.detail}
                  </Text>
                ))
              )}
            </Stack>

            <Stack space="space.100">
              <Heading size="small">ISO 13485 / IATF 16949 Audit Readiness Certificate</Heading>
              <Button appearance="primary" isDisabled={busy} onClick={runExportCertificate}>
                Generate Verifiable Audit Certificate
              </Button>
              {certificate && <CodeBlock language="markdown" text={certificate} />}
            </Stack>
          </Stack>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
