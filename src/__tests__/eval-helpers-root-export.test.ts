import shield360, { isPassed, getFailedEvals, isAllPassed, getPassRate } from '../index';
import type { OfflineEvalResult, BatchEvalResult } from '../index';

const evaluation = (verdict: string) => ({
  type: 'toxicity',
  score: verdict === 'no' ? 0.1 : 0.9,
  verdict,
  classification: 'none',
  explanation: '',
});

const passing: OfflineEvalResult = { success: true, evaluations: [evaluation('no')] };
const failing: OfflineEvalResult = { success: true, evaluations: [evaluation('no'), evaluation('Yes')] };

describe('eval helpers exported from the package root', () => {
  it('exports the documented helpers as functions', () => {
    expect(typeof shield360).toBe('function');
    for (const fn of [isPassed, getFailedEvals, isAllPassed, getPassRate]) {
      expect(typeof fn).toBe('function');
    }
  });

  it('checks a single result', () => {
    expect(isPassed(passing)).toBe(true);
    expect(isPassed(failing)).toBe(false);
    expect(isPassed({ success: false, evaluations: [] })).toBe(false);
    expect(getFailedEvals(failing)).toHaveLength(1);
    expect(getFailedEvals(passing)).toEqual([]);
  });

  it('checks a batch', () => {
    const batch: BatchEvalResult = { results: [passing, failing] };
    expect(isAllPassed(batch)).toBe(false);
    expect(isAllPassed({ results: [passing] })).toBe(true);
    expect(isAllPassed({ results: [] })).toBe(false);
    expect(getPassRate(batch)).toBe(0.5);
    expect(getPassRate({ results: [] })).toBe(0);
  });
});
