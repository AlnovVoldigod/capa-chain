import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Button,
  ButtonGroup,
  Code,
  Heading,
  Inline,
  Label,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Text,
  Textfield,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import type { ProductionLineConfidence, RegressionAlert, ScenarioId, SopBinding } from '../engine/types';

interface GuardState {
  protected: boolean;
  isDemoFallback: boolean;
  currentPageId?: string | null;
  accessDenied?: boolean;
  message?: string;
  issueKey?: string;
  binding?: SopBinding;
  regressionAlert?: RegressionAlert | null;
  confidence?: ProductionLineConfidence | null;
}

const App = () => {
  const [g, setG] = useState<GuardState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [issueInput, setIssueInput] = useState('');

  const loadGuard = useCallback(async () => {
    setError(null);
    try {
      const res = (await invoke('getConfluenceSopGuard')) as unknown as GuardState;
      setG(res);
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
    }
  }, []);

  useEffect(() => {
    void loadGuard();
  }, [loadGuard]);

  const bindThisPage = useCallback(
    async (preset: ScenarioId) => {
      if (!issueInput.trim()) {
        setError('Enter a Jira issue key (e.g. CAPA-1) before binding this page.');
        return;
      }
      setBusy(true);
      setError(null);
      try {
        const res = (await invoke('bindCurrentConfluencePage', {
          issueKey: issueInput.trim().toUpperCase(),
          preset,
        })) as unknown as GuardState;
        setG(res);
      } catch (e) {
        setError(String((e as Error)?.message ?? e));
      } finally {
        setBusy(false);
      }
    },
    [issueInput],
  );

  if (error && !g) {
    return (
      <SectionMessage appearance="error" title="Unable to load CAPA-Chain SOP Guard">
        <Text>{error}</Text>
      </SectionMessage>
    );
  }

  if (!g) return <Spinner />;

  if (g.accessDenied) {
    return (
      <SectionMessage appearance="warning" title="Restricted Safety SOP">
        <Text>
          {g.message ?? 'This Confluence page is linked to a restricted Jira CAPA that you cannot view.'}
        </Text>
      </SectionMessage>
    );
  }

  return (
    <Stack space="space.150">
      <Inline space="space.100" alignBlock="center">
        <Heading size="medium">CAPA-Chain SOP Guard</Heading>
        {g.protected && g.binding ? (
          <Lozenge appearance={g.regressionAlert ? 'removed' : 'success'} isBold>
            {g.regressionAlert ? 'REGRESSION DETECTED' : 'PROTECTED SOP'}
          </Lozenge>
        ) : (
          <Lozenge>UNBOUND PAGE</Lozenge>
        )}
        {g.confidence && <Lozenge>{`Confidence ${g.confidence.score}%`}</Lozenge>}
      </Inline>

      {error && (
        <SectionMessage appearance="error" title="Bind error">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {g.protected && g.binding ? (
        <>
          {g.isDemoFallback && (
            <SectionMessage appearance="discovery" title="Demo preview">
              <Text>
                This page is not bound directly; showing the active demo SOP seal. You can bind this real
                page below to activate live Confluence edit monitoring.
              </Text>
            </SectionMessage>
          )}
          <Text>
            <Strong>{g.binding.pageTitle}</Strong> · bound to{' '}
            <Code>{g.issueKey ?? g.binding.boundIssueKey}</Code>
          </Text>
          <Text>
            Baseline <Code>{g.binding.baselineHash.slice(0, 8)}</Code> → Current{' '}
            <Code>{g.binding.currentHash.slice(0, 8)}</Code>
          </Text>
          {g.regressionAlert && (
            <SectionMessage appearance="error" title="Safety invariant weakened">
              {g.regressionAlert.violations.map((v) => (
                <Text key={v.invariantId}>{`${v.label} (${v.severity}): ${v.reason}`}</Text>
              ))}
            </SectionMessage>
          )}
          <Heading size="small">Locked safety invariants</Heading>
          {g.binding.invariants.map((inv) => (
            <Text key={inv.id}>{`🔒 [${inv.severity}] ${inv.expectedClause}`}</Text>
          ))}
        </>
      ) : (
        <SectionMessage appearance="information" title="Not yet bound to a CAPA seal">
          <Text>
            Bind this Confluence page to an active Jira CAPA below to automatically guard its safety
            invariants whenever the page is edited.
          </Text>
        </SectionMessage>
      )}

      {(!g.protected || g.isDemoFallback) && g.currentPageId && (
        <Stack space="space.100">
          <Heading size="small">Bind This Live Confluence Page</Heading>
          <Label labelFor="capa-issue-key">Jira CAPA Issue Key (e.g. CAPA-1)</Label>
          <Textfield
            id="capa-issue-key"
            name="issueKey"
            placeholder="CAPA-1"
            value={issueInput}
            onChange={(e) => setIssueInput(e.target.value)}
          />
          <ButtonGroup>
            <Button
              appearance="primary"
              isDisabled={busy}
              onClick={() => bindThisPage('BRAKE_CALIPER_TORQUE')}
            >
              Bind with Brake Torque Invariants
            </Button>
            <Button isDisabled={busy} onClick={() => bindThisPage('EV_BATTERY_THERMAL')}>
              Bind with EV Battery Invariants
            </Button>
          </ButtonGroup>
        </Stack>
      )}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
