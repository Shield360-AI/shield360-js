/**
 * Sink rules (README "Sink rules"): data from the built-in list or the
 * verified signed config that points an existing detector at a library
 * function the SDK does not hook itself. No rule carries code: a rule names
 * a module, a dotted path to a function, an argument and one of the checks,
 * and the generic wrapper here runs that check.
 *
 * Rules are applied to modules already loaded and, through one
 * require-in-the-middle registration per rule set, to modules loaded later.
 * Wrappers are RASP's own (not shimmer's), as in the database hook, so
 * tracing that wraps the same function stacks in either order.
 *
 * SHIELD: CVE function guards (README "CVE function guards") are sink rules
 * that carry `cves`: version-gated, capped by the `virtual_patch` mode, with
 * three checks of their own and per-guard call counters (../guards.ts).
 */
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { performance } from 'perf_hooks';
import { InstrumentationBase, InstrumentationNodeModuleDefinition } from '@opentelemetry/instrumentation';
import { currentContext, inputsOf } from '../context';
import {
  detectCode,
  detectCommand,
  detectDeserialization,
  detectNoSql,
  detectPath,
  detectSql,
  detectSsrf,
  detectXml,
  type DeserFormat,
  type FileOp,
} from '../detect';
import { allowLists, check, isActive } from '../engine';
import { SQL_DIALECTS, type SqlDialect } from '../lexers';
import { RaspBlockedError, type Finding, type RaspInput, type RaspMode } from '../types';
import {
  countCall,
  GUARD_CHECKS,
  GUARD_ID,
  guardStats,
  inputIn,
  MAX_GUARDS,
  parseGuard,
  runGuardCheck,
  setGuardsInForce,
  TAINT_MIN,
  versionInRanges,
  type Guard,
  type GuardCheck,
  type GuardStats,
} from '../guards';
import builtIn from '../data/default-sinks.json';
import { isRaspWrapper, markRaspWrapper } from './marks';
import { moduleExports } from './esm';

export type SinkCheck = 'sql' | 'nosql' | 'command' | 'path' | 'ssrf' | 'code' | 'deser' | 'xml' | GuardCheck;

export type SinkRule = {
  id: string;
  title?: string;
  runtimes?: string[];
  module: string;
  target: string;
  check: SinkCheck;
  arg: number;
  field?: string;
  dialect?: SqlDialect;
  op?: FileOp;
  format?: DeserFormat;
  resolvesExternal?: boolean;
  action: Exclude<RaspMode, 'off'>;
  /** SHIELD: CVE function guards — present when the rule carries `cves`. */
  guard?: Guard;
};

const MAX_RULES = 64;
/** Rule ids: dot-separated words, short enough that the event sink `rule:<id>` fits its 64 characters. */
const RULE_ID = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$/;
const SEGMENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const MODULE = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*(\/[\w.-]+)*$/i;
const CHECKS = new Set<string>(['sql', 'nosql', 'command', 'path', 'ssrf', 'code', 'deser', 'xml']);
const DIALECTS = new Set<SqlDialect>(SQL_DIALECTS);
const OPS = new Set<FileOp>(['read', 'write', 'append', 'delete', 'rename', 'list', 'open']);
const FORMATS = new Set<DeserFormat>([
  'pickle',
  'marshal',
  'yaml',
  'jsonpickle',
  'node_serialize',
  'funcster',
  'binaryformatter',
  'typename',
  'java',
  'snakeyaml',
]);

/** One rule, checked field by field; null drops it (never the whole list). */
export function parseSinkRule(raw: unknown): SinkRule | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.id !== 'string' || r.id.length > 59 || !RULE_ID.test(r.id)) return null;
  const isGuard = r.cves !== undefined;
  if (isGuard && !GUARD_ID.test(r.id)) return null;
  if (typeof r.module !== 'string' || r.module.length > 200 || !MODULE.test(r.module)) return null;
  if (typeof r.target !== 'string') return null;
  const segments = r.target.split('.');
  if (!segments.length || segments.length > 4 || segments.some((s) => !SEGMENT.test(s) || s === '__proto__' || s === 'constructor')) return null;
  if (typeof r.check !== 'string' || !(CHECKS.has(r.check) || (isGuard && GUARD_CHECKS.has(r.check)))) return null;
  const guard = isGuard ? parseGuard(r, r.check) : undefined;
  if (guard === null) return null;
  if (r.runtimes !== undefined && !(Array.isArray(r.runtimes) && r.runtimes.every((x) => typeof x === 'string'))) return null;
  if (Array.isArray(r.runtimes) && !r.runtimes.includes('node')) return null;
  const arg = r.arg === undefined ? 0 : r.arg;
  if (typeof arg !== 'number' || !Number.isInteger(arg) || arg < 0 || arg > 16) return null;
  if (r.field !== undefined && (typeof r.field !== 'string' || !SEGMENT.test(r.field))) return null;
  if (r.dialect !== undefined && !DIALECTS.has(r.dialect as SqlDialect)) return null;
  if (r.op !== undefined && !OPS.has(r.op as FileOp)) return null;
  if (r.check === 'deser' && !FORMATS.has(r.format as DeserFormat)) return null;
  const action = r.action === undefined ? 'monitor' : r.action;
  if (action !== 'monitor' && action !== 'block') return null;
  return {
    id: r.id,
    title: typeof r.title === 'string' ? r.title : undefined,
    module: r.module,
    target: r.target,
    check: r.check as SinkCheck,
    arg,
    field: r.field as string | undefined,
    dialect: r.dialect as SqlDialect | undefined,
    op: r.op as FileOp | undefined,
    format: r.format as DeserFormat | undefined,
    resolvesExternal: r.resolvesExternal === true,
    action,
    ...(guard ? { guard } : {}),
  };
}

/**
 * A list: at most 64 sink rules and, apart, at most 256 guards; invalid ones
 * dropped one by one, duplicate ids keep the first.
 */
export function parseSinkRules(raw: unknown): SinkRule[] {
  if (!Array.isArray(raw)) return [];
  const out: SinkRule[] = [];
  const ids = new Set<string>();
  let rules = 0;
  let guards = 0;
  for (const item of raw) {
    if (rules >= MAX_RULES && guards >= MAX_GUARDS) break;
    const rule = parseSinkRule(item);
    if (!rule || ids.has(rule.id)) continue;
    if (rule.guard ? guards >= MAX_GUARDS : rules >= MAX_RULES) continue;
    if (rule.guard) guards++;
    else rules++;
    ids.add(rule.id);
    out.push(rule);
  }
  return out;
}

export const BUILT_IN_SINKS: SinkRule[] = parseSinkRules((builtIn as { sinks?: unknown }).sinks);

/** The value a rule checks, from the call's arguments. */
function valueOf(rule: SinkRule, values: unknown[]): unknown {
  const v = values[rule.arg];
  if (rule.check === 'nosql') return v;
  if (typeof v === 'string') return v;
  if (rule.field && v && typeof v === 'object') {
    const f = (v as Record<string, unknown>)[rule.field];
    if (typeof f === 'string') return f;
  }
  return undefined;
}

/** SHIELD: CVE function guards — the value the guard checks look at: the argument, or its `field` whatever its type. */
function guardValue(rule: SinkRule, values: unknown[]): unknown {
  const v = values[rule.arg];
  if (rule.field && v && typeof v === 'object' && !Array.isArray(v)) return (v as Record<string, unknown>)[rule.field];
  return v;
}

function detect(rule: SinkRule, value: unknown): Finding | null {
  const ctx = currentContext();
  if (!ctx) return null;
  const inputs = inputsOf(ctx);
  if (!inputs.length) return null;
  if (rule.check === 'nosql') return value && typeof value === 'object' ? detectNoSql(value, ctx.trees, inputs) : null;
  if (typeof value !== 'string') return null;
  switch (rule.check) {
    case 'sql':
      return detectSql(value, inputs, rule.dialect ?? 'generic');
    case 'command':
      return detectCommand(value, inputs);
    case 'path':
      return detectPath(value, rule.op ?? 'read', inputs, allowLists().fileRoots, ctx.inRequest);
    case 'ssrf':
      return detectSsrf(value, inputs, []);
    case 'code':
      return detectCode(value, inputs);
    case 'deser':
      return detectDeserialization(rule.format as DeserFormat, value, inputs);
    case 'xml':
      return detectXml(value, inputs, Boolean(rule.resolvesExternal));
    default:
      return null;
  }
}

let checking = false;

function inspect(rule: SinkRule, values: unknown[]): void {
  if (checking || !isActive()) return;
  checking = true;
  try {
    // The rule's action caps the decision (the attack type's mode still applies).
    check(`rule:${rule.id}`, () => {
      const f = detect(rule, valueOf(rule, values));
      return f ? { ...f, action: rule.action } : null;
    });
  } catch (error) {
    if (error instanceof RaspBlockedError) throw error;
  } finally {
    checking = false;
  }
}

type Method = (...args: unknown[]) => unknown;

/** SHIELD: CVE function guards — a guard's finding: attack `virtual_patch`, rule `vp.<id>`, its first CVE. */
function guardFinding(rule: SinkRule, input: RaspInput | undefined, action: Exclude<RaspMode, 'off'>): Finding {
  return { attack: 'virtual_patch', rule: `vp.${rule.id}`, cve: rule.guard?.cve, input, action };
}

/** SHIELD: CVE function guards — runs the guard's check before the call (and counts tainted calls). */
function inspectGuard(rule: SinkRule, values: unknown[], s: GuardStats): void {
  checking = true;
  try {
    check(`rule:${rule.id}`, () => {
      const ctx = currentContext();
      if (GUARD_CHECKS.has(rule.check)) {
        const value = guardValue(rule, values);
        if (!ctx) {
          // Outside a request only `proto` can say anything, and only at monitor level.
          const r = rule.check === 'proto' ? runGuardCheck('proto', rule.guard as Guard, value, null) : null;
          return r?.finding ? guardFinding(rule, undefined, 'monitor') : null;
        }
        const r = runGuardCheck(rule.check as GuardCheck, rule.guard as Guard, value, inputsOf(ctx));
        if (r.tainted) s.inputCalls++;
        return r.finding ? guardFinding(rule, r.input, rule.action) : null;
      }
      if (!ctx) return null;
      const value = valueOf(rule, values);
      const f = detect(rule, value);
      const inputs = ctx.inputs;
      if (f?.input || (inputs.length && inputIn(value, inputs, TAINT_MIN))) s.inputCalls++;
      return f ? guardFinding(rule, f.input, rule.action) : null;
    });
  } catch (error) {
    if (error instanceof RaspBlockedError) throw error;
  } finally {
    checking = false;
  }
}

/** SHIELD: CVE function guards — a call that took longer than `maxMs` (report-only, never blocks). */
function reportSlow(rule: SinkRule): void {
  if (checking || !isActive()) return;
  checking = true;
  try {
    check(`rule:${rule.id}`, () => guardFinding(rule, undefined, 'monitor'));
  } catch {
    // never blocks
  } finally {
    checking = false;
  }
}

/**
 * SHIELD: CVE function guards — a call of a guarded function: counted,
 * checked when RASP is on, timed when the guard has `maxMs`. Outside a
 * request this is a counter increment and a context lookup.
 */
function guardCall(rule: SinkRule, fn: Method, self: unknown, values: unknown[], newTarget: unknown): unknown {
  countCall(guardStats(rule.id));
  if (!checking && isActive()) inspectGuard(rule, values, guardStats(rule.id));
  const maxMs = rule.guard?.maxMs;
  const run = () => (newTarget ? Reflect.construct(fn, values, newTarget as Method) : Reflect.apply(fn, self, values));
  if (maxMs === undefined) return run();
  const start = performance.now();
  try {
    return run();
  } finally {
    if (performance.now() - start > maxMs) reportSlow(rule);
  }
}
/** Per owner and key: the original, RASP's wrapper, and the rule it currently checks (none = pass through). */
type Wrapped = { original: Method; wrapper: Method; rule?: SinkRule };
const registry = new Map<object, Map<string, Wrapped>>();

/** The owner object and key a rule's target names in a module's exports. */
function resolve(exports: unknown, target: string): { owner: object; key: string } | null {
  const segments = target.split('.');
  let owner: unknown = exports;
  for (const s of segments.slice(0, -1)) {
    if (!owner || (typeof owner !== 'object' && typeof owner !== 'function')) return null;
    owner = Reflect.get(owner as object, s);
  }
  if (!owner || (typeof owner !== 'object' && typeof owner !== 'function')) return null;
  return { owner: owner as object, key: segments[segments.length - 1] };
}

function apply(rule: SinkRule, exports: unknown, version?: string | null): void {
  try {
    // SHIELD: CVE function guards — only a loaded version in one of the ranges (or one that cannot be read).
    let s: GuardStats | undefined;
    if (rule.guard) {
      s = guardStats(rule.id);
      s.version = version ?? null;
      if (!versionInRanges(version, rule.guard.versions)) return;
    }
    const at = resolve(exports, rule.target);
    if (!at) return;
    let methods = registry.get(at.owner);
    const known = methods?.get(at.key);
    if (known) {
      known.rule = rule;
      if (s) s.wrapped = true;
      return;
    }
    const descriptor = Object.getOwnPropertyDescriptor(at.owner, at.key);
    const current = descriptor?.value;
    // Not an own function, or already one of RASP's built-in hooks: one check per call.
    if (typeof current !== 'function' || isRaspWrapper(current)) return;
    const entry: Wrapped = { original: current, wrapper: current, rule };
    const wrapper = function (this: unknown, ...values: unknown[]): unknown {
      const r = entry.rule;
      if (r?.guard) return guardCall(r, current, this, values, new.target);
      if (r) inspect(r, values);
      return new.target ? Reflect.construct(current, values, new.target) : Reflect.apply(current, this, values);
    };
    for (const key of Reflect.ownKeys(current)) {
      if (key === '__wrapped' || key === '__original' || key === '__unwrap') continue;
      Object.defineProperty(wrapper, key, Object.getOwnPropertyDescriptor(current, key)!);
    }
    entry.wrapper = wrapper;
    markRaspWrapper(wrapper);
    Object.defineProperty(at.owner, at.key, { ...descriptor, value: wrapper });
    if (!methods) registry.set(at.owner, (methods = new Map()));
    methods.set(at.key, entry);
    if (s) s.wrapped = true;
  } catch {
    // A shape the rule does not fit: leave the module alone.
  }
}

/** Switches every rule off; puts originals back where RASP's wrapper is still on top. */
function releaseAll(): void {
  for (const [owner, methods] of [...registry]) {
    for (const [key, entry] of [...methods]) {
      entry.rule = undefined;
      if (Object.getOwnPropertyDescriptor(owner, key)?.value === entry.wrapper) {
        const descriptor = Object.getOwnPropertyDescriptor(owner, key)!;
        Object.defineProperty(owner, key, { ...descriptor, value: entry.original });
        methods.delete(key);
      }
    }
    if (!methods.size) registry.delete(owner);
  }
}

let pending: SinkRule[] = [];

/** Registers the rule set's modules for when the app loads them. */
export class RaspSinkInstrumentation extends InstrumentationBase {
  constructor() {
    super('shield360/instrumentation-rasp-sinks', '1.0.0', { enabled: false });
  }
  protected init(): InstrumentationNodeModuleDefinition[] {
    const byModule = new Map<string, SinkRule[]>();
    for (const r of pending) byModule.set(r.module, [...(byModule.get(r.module) ?? []), r]);
    return [...byModule].map(
      ([name, rules]) =>
        new InstrumentationNodeModuleDefinition(name, ['*'], (exports, moduleVersion) => {
          for (const r of rules) apply(r, moduleExports(exports), r.guard ? moduleVersion ?? packageVersion(r.module) : undefined);
          return exports;
        }),
    );
  }
}

let instrumentation: RaspSinkInstrumentation | undefined;
let current: SinkRule[] = [];

/** The npm package a module name belongs to (`@scope/name/sub` is `@scope/name`). */
function packageName(module: string): string {
  const parts = module.split('/');
  return module.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
}

/**
 * SHIELD: CVE function guards — the version in the package.json of the
 * package the module resolves to, or null when it cannot be read.
 */
export function packageVersion(module: string, resolved?: string): string | null {
  try {
    const name = packageName(module);
    let dir = dirname(resolved ?? require.resolve(module));
    for (let i = 0; i < 12; i++) {
      try {
        const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { name?: unknown; version?: unknown };
        if (pkg.name === name) return typeof pkg.version === 'string' ? pkg.version : null;
      } catch {
        // no package.json here
      }
      const up = dirname(dir);
      if (up === dir) break;
      dir = up;
    }
  } catch {
    // not resolvable
  }
  return null;
}

/** Rules for modules the app has already loaded (never loads a module). */
function applyLoaded(rules: SinkRule[]): void {
  for (const rule of rules) {
    try {
      const file = require.resolve(rule.module);
      const cached = require.cache[file];
      if (cached) apply(rule, cached.exports, rule.guard ? packageVersion(rule.module, file) : undefined);
    } catch {
      // not installed, or not resolvable from the SDK
    }
  }
}

/**
 * Makes `rules` the rule set: rules no longer listed stop checking at once,
 * new ones apply to loaded modules now and to others when loaded. Never throws.
 */
export function setSinkRules(rules: SinkRule[]): void {
  try {
    releaseAll();
    current = rules;
    setGuardsInForce(rules.filter((r) => r.guard).map((r) => r.id));
    try {
      instrumentation?.disable();
    } catch {
      // never
    }
    instrumentation = undefined;
    if (!rules.length) return;
    pending = rules;
    instrumentation = new RaspSinkInstrumentation();
    instrumentation.enable();
    applyLoaded(rules);
  } catch {
    // fail open
  }
}

/** The rule set in force (tests, diagnostics). */
export function sinkRules(): SinkRule[] {
  return current;
}

/** Applies the built-in rules. Idempotent; never throws. */
export function installSinkHooks(): boolean {
  setSinkRules(BUILT_IN_SINKS);
  return true;
}

export function uninstallSinkHooks(): void {
  setSinkRules([]);
}

/** Tests: apply one rule to a module object directly (a guard with the version given, null = unreadable). */
export function applySinkRule(rule: SinkRule, exports: unknown, version: string | null = null): void {
  current = [...current, rule];
  if (rule.guard) setGuardsInForce(current.filter((r) => r.guard).map((r) => r.id));
  apply(rule, exports, version);
}
