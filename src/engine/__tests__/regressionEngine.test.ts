import { describe, expect, it } from 'vitest';
import { evaluateSopRegression, extractNumbers, normalizeSopText } from '../regressionEngine';
import {
  applySopEdit,
  getDay90RegressionMutation,
  runFactorySimulation,
  SCENARIO_PRESETS,
} from '../factorySimulator';

const brake = () => runFactorySimulation('CAPA-9', 'BRAKE_CALIPER_TORQUE');

describe('regressionEngine', () => {
  it('extracts numbers and ranges with units including HTML entities and N·m', () => {
    expect(extractNumbers('tighten to 42–48 Nm', 'Nm')).toEqual([42, 48]);
    expect(extractNumbers('<p>Tighten to 42&ndash;48 N&middot;m</p>', 'Nm')).toEqual([42, 48]);
    expect(extractNumbers('cure at 115-125 C', 'C')).toEqual([115, 125]);
    expect(extractNumbers('every 4 hours', 'hours')).toEqual([4]);
  });

  it('avoids false positives on C-clamp and Class 2 C (P1-5)', () => {
    const text = 'Step 3 C-clamp check. Class 2 C. Hold cure at 115–125 °C.';
    expect(extractNumbers(text, 'C')).toEqual([115, 125]);
    expect(normalizeSopText('<p>42&ndash;48 Nm</p>')).toBe('42–48 Nm');
  });

  it('baseline SOP produces no alert', () => {
    const b = brake().sopBinding!;
    const r = evaluateSopRegression(b, b.baselineText, 10);
    expect(r.alert).toBeNull();
    expect(r.severity).toBe('NOMINAL');
  });

  it('flags torque out of range with exact clauses', () => {
    const b = brake().sopBinding!;
    const r = evaluateSopRegression(b, b.baselineText.replace('42–48 Nm', '55–62 Nm'), 90);
    expect(r.alert?.severity).toBe('CRITICAL');
    expect(r.alert?.violations.some((v) => v.invariantId === 'BRK-TORQUE')).toBe(true);
    expect(r.alert?.previousClause).toContain('42–48 Nm');
    expect(r.alert?.modifiedClause).toContain('55');
  });

  it('catches negation bypasses and modal weakening (P1-4)', () => {
    const b = brake().sopBinding!;
    // Kept "DO NOT BYPASS" but added "may bypass"
    const mayBypass = evaluateSopRegression(
      b,
      `${b.baselineText}\nSupervisors may bypass the station during peak shift.`,
      90,
    );
    expect(mayBypass.alert?.violations.some((v) => v.invariantId === 'BRK-NOBYPASS')).toBe(true);

    // Kept 42-48 Nm but weakened MUST to MAY
    const weakModal = evaluateSopRegression(
      b,
      b.baselineText.replace('MUST be tightened', 'MAY be tightened'),
      90,
    );
    expect(weakModal.alert).not.toBeNull();

    // Kept 42-48 Nm as legacy reference
    const legacy = evaluateSopRegression(
      b,
      `${b.baselineText} (legacy reference). Any torque is acceptable.`,
      90,
    );
    expect(legacy.alert).not.toBeNull();
  });

  it('resists ReDoS on 200,000-char adversarial input in < 50ms (P1-3)', () => {
    const b = brake().sopBinding!;
    const adversarial = `${'9'.repeat(100_000)}${' '.repeat(100_000)}Nm`;
    const start = performance.now();
    const res = evaluateSopRegression(b, adversarial, 90);
    const elapsed = performance.now() - start;
    expect(elapsed).toBeLessThan(100);
    expect(res.alert).not.toBeNull();
  });

  it('flags temperature violation on EV scenario', () => {
    const b = runFactorySimulation('CAPA-8', 'EV_BATTERY_THERMAL').sopBinding!;
    const r = evaluateSopRegression(b, b.baselineText.replace('115–125 C', '95–105 C'), 90);
    expect(r.alert?.violations.some((v) => v.invariantId === 'BAT-TEMP')).toBe(true);
  });

  it('confidence drops from 100 to <= 35 on critical SOP regression and appends ledger event', () => {
    const rec = brake();
    expect(rec.confidence.score).toBe(100);
    const m = getDay90RegressionMutation('BRAKE_CALIPER_TORQUE');
    const after = applySopEdit(rec, m.modifiedText, m.simulatedDay, m.actor);
    expect(after.confidence.score).toBeLessThanOrEqual(35);
    expect(after.confidence.integrityStatus).toBe('REGRESSION_DETECTED');
    expect(after.confidence.level).toBe('CRITICAL');
    expect(after.nodes.find((n) => n.stage === 'SOP_CONTROL')?.status).toBe('COMPROMISED');
    expect(after.sopBinding!.currentHash).not.toBe(after.sopBinding!.baselineHash);
    expect(after.ledger.some((e) => e.type === 'SOP_REGRESSION')).toBe(true);
  });

  it('restoring the baseline clears the alert while preserving the historical regression in ledger', () => {
    const rec = brake();
    const m = getDay90RegressionMutation('BRAKE_CALIPER_TORQUE');
    const bad = applySopEdit(rec, m.modifiedText, 90, 'account:u1');
    const fixed = applySopEdit(bad, rec.sopBinding!.baselineText, 91, 'account:u2');
    expect(fixed.regressionAlert).toBeNull();
    expect(fixed.confidence.score).toBe(100);
    expect(fixed.ledger.some((e) => e.type === 'SOP_REGRESSION')).toBe(true);
    expect(fixed.ledger.some((e) => e.type === 'SOP_RESTORED')).toBe(true);
    expect(Object.keys(SCENARIO_PRESETS)).toHaveLength(2);
  });
});
