import { describe, expect, it } from 'vitest';
import { GENESIS_HASH, hashText, verifyChainIntegrity } from '../cryptoSeal';
import {
  advanceRecordStage,
  createInitialCapaRecord,
  recompute,
  runFactorySimulation,
} from '../factorySimulator';
import type { CapaRecord } from '../types';

function fullChain(): CapaRecord {
  let r = createInitialCapaRecord('CAPA-1', 'B1');
  for (let i = 0; i < 5; i++) {
    r = advanceRecordStage(r, {
      summary: `step ${i}`,
      actor: 'account:tester-1',
      evidenceRef: `E${i}`,
      timestamp: `2026-01-0${i + 1}T00:00:00.000Z`,
    });
  }
  return r;
}

describe('cryptoSeal', () => {
  it('hashText is deterministic SHA-256 with Unicode NFC normalization', () => {
    expect(hashText('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(hashText('abc\r\n')).toBe(hashText('abc'));
    const composed = '120\u00B0C \u00E9';
    const decomposed = '120\u00B0C e\u0301';
    expect(hashText(composed)).toBe(hashText(decomposed));
  });

  it('builds a linked, valid 5-stage chain', () => {
    const r = fullChain();
    expect(r.nodes[0].prevHash).toBe(GENESIS_HASH);
    for (let i = 1; i < 5; i++) expect(r.nodes[i].prevHash).toBe(r.nodes[i - 1].hash);
    const v = verifyChainIntegrity(r.nodes, r.sopBinding, r.ledger);
    expect(v.valid).toBe(true);
    expect(v.checkedNodes).toBe(5);
    expect(r.confidence.integrityStatus).toBe('SEALED');
  });

  it('detects tampered summary, actor, label, and prevHash', () => {
    for (const field of ['summary', 'actor', 'label', 'prevHash'] as const) {
      const r = fullChain();
      const nodes = r.nodes.map((n, i) => (i === 2 ? { ...n, [field]: 'evil' } : n));
      const v = verifyChainIntegrity(nodes);
      expect(v.valid).toBe(false);
      expect(v.brokenAtStage).toBe('ROOT_CAUSE');
    }
  });

  it('detects tampering when SOP invariants are emptied or baselineText is altered (P0-4)', () => {
    const sim = runFactorySimulation('CAPA-1', 'BRAKE_CALIPER_TORQUE');
    expect(verifyChainIntegrity(sim.nodes, sim.sopBinding, sim.ledger).valid).toBe(true);

    // Attack 1: strip invariants to []
    const stripped = recompute({
      ...sim,
      sopBinding: { ...sim.sopBinding!, invariants: [] },
    });
    expect(verifyChainIntegrity(stripped.nodes, stripped.sopBinding, stripped.ledger).valid).toBe(false);
    expect(stripped.confidence.integrityStatus).toBe('TAMPERED');
    expect(stripped.confidence.score).toBeLessThanOrEqual(20);

    // Attack 2: silently alter baselineText
    const alteredBaseline = recompute({
      ...sim,
      sopBinding: { ...sim.sopBinding!, baselineText: 'Tighten to 99 Nm' },
    });
    expect(verifyChainIntegrity(alteredBaseline.nodes, alteredBaseline.sopBinding, alteredBaseline.ledger).valid).toBe(false);
    expect(alteredBaseline.confidence.integrityStatus).toBe('TAMPERED');

    // Attack 3: tamper ledger event detail
    const tamperedLedger = recompute({
      ...sim,
      ledger: sim.ledger.map((e, i) => (i === 0 ? { ...e, detail: 'forged' } : e)),
    });
    expect(verifyChainIntegrity(tamperedLedger.nodes, tamperedLedger.sopBinding, tamperedLedger.ledger).valid).toBe(false);
    expect(tamperedLedger.confidence.integrityStatus).toBe('TAMPERED');
  });

  it('tampered chain crushes confidence to <= 20 and flags TAMPERED', () => {
    const r = fullChain();
    const bad = recompute({
      ...r,
      nodes: r.nodes.map((n, i) => (i === 0 ? { ...n, summary: 'forged' } : n)),
    });
    expect(bad.confidence.score).toBeLessThanOrEqual(20);
    expect(bad.confidence.integrityStatus).toBe('TAMPERED');
  });
});
