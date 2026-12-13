import { describe, expect, it } from 'vitest';
import { verifyChainIntegrity } from '../cryptoSeal';
import { applySopEdit, getDay90RegressionMutation, runFactorySimulation } from '../factorySimulator';
import type { ScenarioId } from '../types';

describe.each<[ScenarioId, string, string]>([
  ['BRAKE_CALIPER_TORQUE', 'BC-2026-09', 'IATF 16949'],
  ['EV_BATTERY_THERMAL', 'EV-4410', 'ISO 13485'],
])('factory simulator: %s', (id, batch, std) => {
  it('produces 5 sealed stages, valid chain, 100% confidence', () => {
    const r = runFactorySimulation('CAPA-1', id);
    expect(r.batchId).toBe(batch);
    expect(r.standard).toBe(std);
    expect(r.simulatedDay).toBe(60);
    expect(r.nodes.map((n) => n.stage)).toEqual(['FIELD_DEFECT', 'BATCH_ISOLATION', 'ROOT_CAUSE', 'SOP_CONTROL', 'VERIFICATION_SEAL']);
    expect(r.nodes.every((n) => n.status === 'SEALED')).toBe(true);
    expect(verifyChainIntegrity(r.nodes).valid).toBe(true);
    expect(r.confidence.score).toBe(100);
    expect(r.confidence.integrityStatus).toBe('SEALED');
    expect(r.sopBinding).not.toBeNull();
  });

  it('is deterministic', () => {
    const a = runFactorySimulation('CAPA-1', id);
    const b = runFactorySimulation('CAPA-1', id);
    expect(a.nodes.map((n) => n.hash)).toEqual(b.nodes.map((n) => n.hash));
  });

  it('Day-90 SOP mutation triggers REGRESSION_DETECTED', () => {
    const r = runFactorySimulation('CAPA-1', id);
    const m = getDay90RegressionMutation(id);
    expect(m.simulatedDay).toBe(90);
    const after = applySopEdit(r, m.modifiedText, m.simulatedDay, m.actor);
    expect(after.regressionAlert).not.toBeNull();
    expect(after.regressionAlert!.violations.length).toBeGreaterThanOrEqual(2);
    expect(after.confidence.integrityStatus).toBe('REGRESSION_DETECTED');
    expect(after.confidence.score).toBeLessThan(50);
  });
});
