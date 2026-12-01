/**
 * CVE function guards (README "CVE function guards"): the shared cases
 * (sdk/rasp/testdata/guards.json), the guard at work on stand-in modules
 * (lodash template/set/merge, minimist, a ReDoS-prone range parser), the
 * virtual_patch mode cap, version gating, the counters and the reachability
 * report with its first-call debounce.
 */
import { join } from 'path';
import { runWithInputs } from '../context';
import { configureEngine, setEventSink } from '../engine';
import {
  compareVersions,
  FIRST_CALL_EVERY_MS,
  FIRST_CALL_SETTLE_MS,
  guardReport,
  MAX_GUARDS,
  resetGuards,
  runGuardCheck,
  setGuardReportSink,
  versionInRanges,
  type GuardCheck,
} from '../guards';
import { applySinkRule, packageVersion, parseSinkRule, parseSinkRules, setSinkRules, type SinkRule } from '../hooks/sinks';
import { RaspReporter, RASP_GUARDS } from '../reporter';
import { RaspBlockedError, type AttackType, type RaspInput, type RaspMode } from '../types';
import { loadJson } from './corpus';

type Case = { name: string };
const fixture = loadJson('testdata/guards.json') as {
  versions: { a: string; b: string; cmp: number }[];
  ranges: { version: string | null; ranges?: [string, string][]; in: boolean }[];
  rules: (Case & { valid: boolean; raw: Record<string, unknown> })[];
  checks: (Case & { rule: Record<string, unknown>; value: unknown; inputs: { value: string; key: string }[] | null; finding: boolean; tainted: boolean; runtimes?: string[] })[];
};

const req = (value: string, key = 'query.q'): RaspInput => ({ value, key, source: 'request' });
const inRequest = <T>(inputs: RaspInput[], fn: () => T): T => runWithInputs(inputs, fn, { inRequest: true });

const events: { attrs: Record<string, string> }[] = [];
function engine(mode: RaspMode, virtualPatch: RaspMode, attacks: Partial<Record<AttackType, RaspMode>> = {}) {
  configureEngine({ enabled: true, applicationName: 'a', mode, attacks: { virtual_patch: virtualPatch, ...attacks }, env: {} });
}

beforeEach(() => {
  events.length = 0;
  resetGuards();
  engine('block', 'block');
  setEventSink({ add: (e) => events.push(e) });
});
afterEach(() => {
  setSinkRules([]);
  setGuardReportSink(undefined);
  resetGuards();
  setEventSink(undefined);
  configureEngine({ enabled: false, applicationName: 'default', env: {} });
  jest.useRealTimers();
});

describe('guards.json conformance', () => {
  it.each(fixture.versions.map((c) => [`${c.a} vs ${c.b}`, c] as const))('version order: %s', (_n, c) => {
    expect(compareVersions(c.a, c.b)).toBe(c.cmp);
    expect(compareVersions(c.b, c.a)).toBe(-c.cmp || 0);
  });

  it.each(fixture.ranges.map((c) => [`${c.version} in ${JSON.stringify(c.ranges)}`, c] as const))('ranges: %s', (_n, c) => {
    expect(versionInRanges(c.version, c.ranges)).toBe(c.in);
  });

  it.each(fixture.rules.map((c) => [c.name, c] as const))('rule: %s', (_n, c) => {
    const parsed = parseSinkRule(c.raw);
    expect(parsed !== null).toBe(c.valid);
    if (parsed && c.valid) expect(parsed.guard?.cves).toEqual(c.raw.cves);
  });

  it.each(fixture.checks.filter((c) => !c.runtimes || c.runtimes.includes('node')).map((c) => [c.name, c] as const))('check: %s', (_n, c) => {
    const rule = parseSinkRule({ id: 'guard.case', cves: ['CVE-2021-23337'], module: 'm', target: 'f', ...c.rule })!;
    expect(rule).not.toBeNull();
    const inputs = c.inputs ? c.inputs.map((i) => req(i.value, i.key)) : null;
    const r = runGuardCheck(rule.check as GuardCheck, rule.guard!, c.value, inputs);
    expect({ finding: r.finding, tainted: r.tainted }).toEqual({ finding: c.finding, tainted: c.tainted });
  });
});

describe('parsing', () => {
  const guard = (i: number) => ({ id: `guard.g${i}`, cves: ['CVE-2020-8203'], module: 'lodash', target: 'set', check: 'proto' });
  const sink = (i: number) => ({ id: `sink.s${i}`, module: 'm', target: 'a', check: 'sql' });

  it('guards have their own cap of 256 and do not crowd out the 64 sink rules', () => {
    const parsed = parseSinkRules([...Array.from({ length: 300 }, (_, i) => guard(i)), ...Array.from({ length: 70 }, (_, i) => sink(i))]);
    expect(parsed.filter((r) => r.guard)).toHaveLength(MAX_GUARDS);
    expect(parsed.filter((r) => !r.guard)).toHaveLength(64);
  });

  it('drops invalid guards one by one, never the list', () => {
    const parsed = parseSinkRules([guard(1), { ...guard(2), cves: [] }, { ...guard(3), check: 'budget' }, guard(4), { ...guard(5), versions: 'x' }]);
    expect(parsed.map((r) => r.id)).toEqual(['guard.g1', 'guard.g4']);
  });

  it('a rule for another runtime only is dropped', () => {
    expect(parseSinkRule({ ...guard(1), runtimes: ['python'] })).toBeNull();
  });

  it('class pollution segments are Python-only: Node does not flag __class__ or __globals__', () => {
    const g = parseSinkRule({ id: 'guard.x', cves: ['CVE-2023-26145'], module: 'm', target: 'f', check: 'proto' })!.guard!;
    const path = '__class__.__init__.__globals__.SECRET';
    expect(runGuardCheck('proto', g, path, [req(path)]).finding).toBe(false);
  });

  it('the event CVE is the first CVE id, skipping GHSA ids', () => {
    expect(parseSinkRule({ ...guard(1), cves: ['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'] })!.guard!.cve).toBe('CVE-2021-44906');
  });
});

// ---- Stand-in modules ---------------------------------------------------------

function fakeLodash() {
  const template = jest.fn((src: string, options?: { variable?: string }) => `${src}:${options?.variable ?? ''}`);
  const set = jest.fn((obj: Record<string, unknown>, _path: unknown, _value: unknown) => obj);
  const merge = jest.fn((obj: Record<string, unknown>, ..._sources: unknown[]) => obj);
  return { template, set, merge, exports: { template, set, merge } };
}

const guardRule = (fields: Record<string, unknown>): SinkRule => {
  const r = parseSinkRule({ module: 'lodash', cves: ['CVE-2021-23337'], ...fields });
  if (!r) throw new Error(`invalid rule ${JSON.stringify(fields)}`);
  return r;
};

const templateGuard = (action: RaspMode = 'block') =>
  guardRule({ id: 'guard.cve_2021_23337.lodash_template', target: 'template', check: 'code', arg: 1, field: 'variable', versions: [['0', '4.17.21']], action });
const setGuard = (action: RaspMode = 'block') => guardRule({ id: 'guard.cve_2020_8203.lodash_set', cves: ['CVE-2020-8203'], target: 'set', check: 'proto', arg: 1, action });
const mergeGuard = () => guardRule({ id: 'guard.cve_2018_16487.lodash_merge', cves: ['CVE-2018-16487'], target: 'merge', check: 'proto', arg: 1, action: 'block' });

const INJECT = "x){return process.mainModule.require('child_process').execSync('id')}; with(obj";

describe('a guard at work', () => {
  it('lodash template (CVE-2021-23337): the code check on options.variable blocks when vp mode and the rule say block', () => {
    const l = fakeLodash();
    applySinkRule(templateGuard(), l.exports, '4.17.20');
    expect(() => inRequest([req(INJECT, 'body.variable')], () => l.exports.template('<%= a %>', { variable: INJECT }))).toThrow(RaspBlockedError);
    expect(l.template).not.toHaveBeenCalled();
    expect(events[0].attrs).toMatchObject({
      'shield360.rasp.attack': 'virtual_patch',
      'shield360.rasp.rule': 'vp.guard.cve_2021_23337.lodash_template',
      'shield360.rasp.sink': 'rule:guard.cve_2021_23337.lodash_template',
      'shield360.rasp.cve': 'CVE-2021-23337',
      'shield360.rasp.decision': 'blocked',
      'shield360.rasp.input_key': 'body.variable',
    });
  });

  it('a benign call passes through and is not an event', () => {
    const l = fakeLodash();
    applySinkRule(templateGuard(), l.exports, '4.17.20');
    expect(inRequest([req('hello there')], () => l.exports.template('<%= a %>', { variable: 'data' }))).toBe('<%= a %>:data');
    expect(events).toHaveLength(0);
  });

  it('the guard is capped by virtual_patch, not by the check’s attack type', () => {
    engine('monitor', 'block', { code_injection: 'off' });
    const l = fakeLodash();
    applySinkRule(templateGuard(), l.exports, '4.17.20');
    expect(() => inRequest([req(INJECT)], () => l.exports.template('t', { variable: INJECT }))).toThrow(RaspBlockedError);
  });

  it('virtual_patch monitor never blocks, whatever the rule says', () => {
    engine('block', 'monitor');
    const l = fakeLodash();
    applySinkRule(templateGuard('block'), l.exports, '4.17.20');
    expect(inRequest([req(INJECT)], () => l.exports.template('t', { variable: INJECT }))).toBe(`t:${INJECT}`);
    expect(events[0].attrs['shield360.rasp.decision']).toBe('monitored');
  });

  it('virtual_patch block blocks only when the rule action is block', () => {
    const l = fakeLodash();
    applySinkRule(templateGuard('monitor'), l.exports, '4.17.20');
    expect(inRequest([req(INJECT)], () => l.exports.template('t', { variable: INJECT }))).toBe(`t:${INJECT}`);
    expect(events[0].attrs['shield360.rasp.decision']).toBe('monitored');
  });

  it('virtual_patch off: nothing is checked or reported, the call is still counted', () => {
    engine('block', 'off');
    const l = fakeLodash();
    applySinkRule(templateGuard(), l.exports, '4.17.20');
    expect(inRequest([req(INJECT)], () => l.exports.template('t', { variable: INJECT }))).toBe(`t:${INJECT}`);
    expect(events).toHaveLength(0);
    expect(guardReport()[0].calls).toBe(1);
  });

  it('lodash set (proto): a path from the request blocks; outside a request it is a monitored finding only', () => {
    const l = fakeLodash();
    applySinkRule(setGuard(), l.exports);
    expect(() => inRequest([req('__proto__.isAdmin', 'query.path')], () => l.exports.set({}, '__proto__.isAdmin', true))).toThrow(RaspBlockedError);
    events.length = 0;
    expect(l.exports.set({}, ['constructor', 'prototype', 'isAdmin'], true)).toEqual({});
    expect(events[0].attrs).toMatchObject({ 'shield360.rasp.decision': 'monitored', 'shield360.rasp.mode': 'monitor' });
    expect(events[0].attrs['shield360.rasp.input_key']).toBeUndefined();
    events.length = 0;
    expect(l.exports.set({}, 'a.b', 1)).toEqual({});
    expect(events).toHaveLength(0);
  });

  it('lodash merge (proto): a JSON body with __proto__ blocks', () => {
    const l = fakeLodash();
    applySinkRule(mergeGuard(), l.exports);
    const raw = '{"__proto__":{"isAdmin":true}}';
    expect(() => inRequest([req(raw, 'body')], () => l.exports.merge({}, JSON.parse(raw)))).toThrow(RaspBlockedError);
    expect(l.merge).not.toHaveBeenCalled();
  });

  it('minimist (proto): argv from input with --__proto__', () => {
    const minimist = jest.fn((args: string[]) => ({ _: args }));
    const exports = { default: minimist };
    applySinkRule(guardRule({ id: 'guard.cve_2021_44906.minimist', cves: ['CVE-2021-44906'], module: 'minimist', target: 'default', check: 'proto', action: 'block' }), exports);
    expect(() => inRequest([req('--__proto__.polluted=yes', 'query.arg')], () => exports.default(['--__proto__.polluted=yes']))).toThrow(RaspBlockedError);
    expect(exports.default(['--port', '8080'])).toEqual({ _: ['--port', '8080'] });
  });

  it('semver-style ReDoS (budget): a long range from input blocks; a short one passes', () => {
    class Range {
      constructor(readonly raw: string) {}
    }
    const exports = { Range };
    applySinkRule(guardRule({ id: 'guard.cve_2022_25883.semver_range', cves: ['CVE-2022-25883'], module: 'semver', target: 'Range', check: 'budget', maxLength: 256, action: 'block' }), exports, '5.7.1');
    const evil = `${'1'.repeat(300)}.0.0`;
    expect(() => inRequest([req(evil, 'query.range')], () => new exports.Range(evil))).toThrow(RaspBlockedError);
    expect(inRequest([req('^1.2.3', 'query.range')], () => new exports.Range('^1.2.3')).raw).toBe('^1.2.3');
    expect(new exports.Range(evil).raw).toBe(evil); // outside a request: no finding
  });

  it('budget maxMs reports a slow call and never blocks', () => {
    const slow = jest.fn((s: string) => {
      const until = Date.now() + 15;
      while (Date.now() < until) {
        // busy
      }
      return s;
    });
    const exports = { parse: slow };
    applySinkRule(guardRule({ id: 'guard.cve_2017_16137.ms', cves: ['CVE-2017-16137'], module: 'ms', target: 'parse', check: 'budget', maxLength: 10_000, maxMs: 5, action: 'block' }), exports);
    expect(inRequest([req('1d')], () => exports.parse('1d'))).toBe('1d');
    expect(events).toHaveLength(1);
    expect(events[0].attrs).toMatchObject({ 'shield360.rasp.decision': 'monitored', 'shield360.rasp.rule': 'vp.guard.cve_2017_16137.ms' });
  });

  it('input: a template from the request (Jinja2-style) blocks; the app’s own template passes', () => {
    const render = jest.fn((src: string) => src.length);
    const exports = { render };
    applySinkRule(guardRule({ id: 'guard.tpl', module: 'tpl', target: 'render', check: 'input', pattern: '\\{\\{|\\{%', action: 'block' }), exports);
    expect(() => inRequest([req('{{ constructor.constructor("x")() }}', 'body.name')], () => exports.render('Hi {{ constructor.constructor("x")() }}'))).toThrow(RaspBlockedError);
    expect(inRequest([req('Alice Smith', 'body.name')], () => exports.render('Hi {{ name }}'))).toBe(13);
  });
});

describe('version gating', () => {
  it('wraps only a loaded version in range; an unreadable version is guarded', () => {
    for (const [version, wrapped] of [
      ['4.17.20', true],
      ['4.17.21', false],
      ['5.0.0', false],
      [null, true],
    ] as const) {
      resetGuards();
      setSinkRules([]);
      const l = fakeLodash();
      applySinkRule(templateGuard(), l.exports, version);
      expect(l.exports.template === l.template).toBe(!wrapped);
      expect(guardReport()[0]).toMatchObject({ wrapped, version });
    }
  });

  it('reads the version from the resolved package.json', () => {
    const pkg = require(join(require.resolve('@opentelemetry/instrumentation').split('/build/')[0], 'package.json')) as { version: string };
    expect(packageVersion('@opentelemetry/instrumentation')).toBe(pkg.version);
    expect(packageVersion('no-such-package-shield360')).toBeNull();
  });
});

describe('reachability', () => {
  it('counts calls, tainted calls and the first call; a call outside a request costs no check', () => {
    const l = fakeLodash();
    applySinkRule(setGuard('monitor'), l.exports);
    l.exports.set({}, 'a.b', 1);
    inRequest([req('user.name', 'query.path')], () => l.exports.set({}, 'user.name', 1));
    inRequest([req('nothing', 'query.q')], () => l.exports.set({}, 'a.b', 1));
    const [g] = guardReport();
    expect(g).toMatchObject({ id: 'guard.cve_2020_8203.lodash_set', wrapped: true, version: null, calls: 3, inputCalls: 1 });
    expect(new Date(g.firstCallAt as string).toISOString()).toBe(g.firstCallAt);
    expect(events).toHaveLength(0);
  });

  it('a loaded-not-called guard reports zero calls and no first call', () => {
    applySinkRule(setGuard(), fakeLodash().exports);
    expect(guardReport()).toEqual([{ id: 'guard.cve_2020_8203.lodash_set', wrapped: true, version: null, calls: 0, inputCalls: 0, firstCallAt: null }]);
  });

  it('a guard whose module is not loaded is reported unwrapped; ordinary sink rules are not reported', () => {
    setSinkRules(parseSinkRules([{ id: 'guard.x', cves: ['CVE-2020-8203'], module: 'not-installed-shield360', target: 'set', check: 'proto' }, { id: 'sink.y', module: 'm', target: 'a', check: 'sql' }]));
    expect(guardReport()).toEqual([{ id: 'guard.x', wrapped: false, version: null, calls: 0, inputCalls: 0, firstCallAt: null }]);
  });

  it('the reporter sends one shield360.rasp.guards record holding the array', () => {
    const r = new RaspReporter({ url: 'https://s.example', apiKey: 'k', applicationName: 'orders-api', now: () => Date.parse('2026-12-01T10:00:00.000Z') });
    const l = fakeLodash();
    applySinkRule(setGuard(), l.exports);
    l.exports.set({}, 'a', 1);
    r.reportGuards(guardReport());
    const [rec] = r.pending();
    expect(rec.name).toBe(RASP_GUARDS);
    expect(rec.attrs).toEqual({ 'shield360.rasp.app': 'orders-api' });
    expect(rec.guards).toEqual([{ id: 'guard.cve_2020_8203.lodash_set', wrapped: true, version: null, calls: 1, inputCalls: 0, firstCallAt: expect.any(String) }]);
    r.reportGuards([]);
    expect(r.pending()).toHaveLength(1);
  });

  it('the first call sends one report after a short settle, then at most once per 10 minutes', () => {
    jest.useFakeTimers({ now: Date.parse('2026-12-01T10:00:00.000Z') });
    const sent: number[] = [];
    setGuardReportSink((g) => sent.push(g.filter((x) => x.calls > 0).length));
    const l = fakeLodash();
    applySinkRule(setGuard(), l.exports);
    applySinkRule(mergeGuard(), l.exports);
    l.exports.set({}, 'a', 1);
    l.exports.set({}, 'b', 1); // not a first call
    jest.advanceTimersByTime(FIRST_CALL_SETTLE_MS - 1);
    expect(sent).toEqual([]);
    jest.advanceTimersByTime(1);
    expect(sent).toEqual([1]);
    l.exports.merge({}, {}); // another guard's first call, soon after
    jest.advanceTimersByTime(FIRST_CALL_SETTLE_MS);
    expect(sent).toEqual([1]);
    jest.advanceTimersByTime(FIRST_CALL_EVERY_MS - FIRST_CALL_SETTLE_MS - 1);
    expect(sent).toEqual([1]);
    jest.advanceTimersByTime(1);
    expect(sent).toEqual([1, 2]);
    jest.advanceTimersByTime(FIRST_CALL_EVERY_MS * 3);
    expect(sent).toEqual([1, 2]);
  });
});
