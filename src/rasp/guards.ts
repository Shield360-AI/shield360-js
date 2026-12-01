/**
 * CVE function guards (README "CVE function guards"): sink rules that carry
 * advisory ids and guard the vulnerable function of a third-party package
 * until the app upgrades. This file holds what is not the wrapper itself:
 * reading the guard fields, the package version order and ranges, the three
 * guard checks (`proto`, `budget`, `input`), the per-guard call counters and
 * the reachability report. hooks/sinks.ts applies guards like any sink rule.
 *
 * Everything here is pure or touches only the counters, so the hot path (a
 * guarded library function called outside a request) costs a counter
 * increment and a context lookup.
 */
import { compilePattern } from './vpatch';
import type { RaspInput } from './types';

export type GuardCheck = 'proto' | 'budget' | 'input';
export const GUARD_CHECKS: ReadonlySet<string> = new Set<GuardCheck>(['proto', 'budget', 'input']);

/** The guard part of a sink rule (present exactly when the rule carries `cves`). */
export type Guard = {
  cves: string[];
  /** The first CVE id among `cves` (the event's `shield360.rasp.cve`), if any. */
  cve?: string;
  versions?: [string, string][];
  maxLength?: number;
  maxMs?: number;
  minLength: number;
  pattern?: RegExp;
};

export const MAX_GUARDS = 256;
export const GUARD_ID = /^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*$/;
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const GHSA = /^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$/;
const VERSION_TEXT = /^v?[0-9A-Za-z][0-9A-Za-z.+_~-]{0,63}$/;
const MAX_CVES = 16;
const MAX_RANGES = 32;
export const MAX_BUDGET_LENGTH = 10_000_000;
/** Inputs are cut at 4096 characters ("Sources of untrusted input"); a longer minimum could never match. */
const INPUT_CUT = 4096;
export const DEFAULT_MIN_LENGTH = 8;
/** The shortest input that makes a call count as carrying request input (`inputCalls`). */
export const TAINT_MIN = 4;
const MAX_PATTERN_TEXT = 64 * 1024;
const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);

/**
 * The guard fields of a raw rule whose `cves` is present, checked; null drops
 * the rule. `check` is the rule's check (already validated by the caller).
 */
export function parseGuard(r: Record<string, unknown>, check: string): Guard | null {
  const cves = r.cves;
  if (!Array.isArray(cves) || !cves.length || cves.length > MAX_CVES) return null;
  if (!cves.every((c) => typeof c === 'string' && (CVE.test(c) || GHSA.test(c)))) return null;
  const g: Guard = { cves: cves as string[], cve: (cves as string[]).find((c) => CVE.test(c)), minLength: DEFAULT_MIN_LENGTH };
  if (r.versions !== undefined) {
    const v = r.versions;
    if (!Array.isArray(v) || v.length > MAX_RANGES) return null;
    if (!v.every((p) => Array.isArray(p) && p.length === 2 && p.every((x) => typeof x === 'string' && VERSION_TEXT.test(x)))) return null;
    if (v.length) g.versions = v as [string, string][];
  }
  if (check === 'budget') {
    if (!isInt(r.maxLength) || r.maxLength < 1 || r.maxLength > MAX_BUDGET_LENGTH) return null;
    g.maxLength = r.maxLength;
  } else if (r.maxLength !== undefined) return null;
  if (r.maxMs !== undefined) {
    if (check !== 'budget' || !isInt(r.maxMs) || r.maxMs < 1 || r.maxMs > 600_000) return null;
    g.maxMs = r.maxMs;
  }
  if (r.minLength !== undefined) {
    if (check !== 'input' || !isInt(r.minLength) || r.minLength < 1 || r.minLength > INPUT_CUT) return null;
    g.minLength = r.minLength;
  }
  if (r.pattern !== undefined) {
    if (check !== 'input' || typeof r.pattern !== 'string') return null;
    const re = compilePattern(r.pattern);
    if (!re) return null;
    g.pattern = re;
  }
  return g;
}

// ---- Versions ---------------------------------------------------------------

type Parsed = { release: number[]; tag: (number | string)[]; kind: number };

/** Release before a pre-release tag; `dev` before other pre-releases; `post` after the release. */
function parseVersion(v: string): Parsed {
  const s = v.trim().replace(/^v/i, '').split('+')[0];
  const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(s);
  const release = m ? m[1].split('.').map((x) => Number(x)) : [];
  const rest = (m ? m[2] : s).replace(/^[-._]/, '');
  const tag = (rest.match(/\d+|[A-Za-z]+/g) ?? []).map((x) => (/^\d/.test(x) ? Number(x) : x.toLowerCase()));
  const first = tag[0];
  const kind = !tag.length ? 1 : first === 'dev' ? -1 : first === 'post' ? 2 : 0;
  return { release, tag, kind };
}

/** Compares two versions in the package's own order (README "Version order"): -1, 0 or 1. */
export function compareVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  for (let i = 0; i < Math.max(pa.release.length, pb.release.length); i++) {
    const d = (pa.release[i] ?? 0) - (pb.release[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  if (pa.kind !== pb.kind) return pa.kind < pb.kind ? -1 : 1;
  for (let i = 0; i < Math.max(pa.tag.length, pb.tag.length); i++) {
    const x = pa.tag[i];
    const y = pb.tag[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    if (typeof x === 'number') return -1;
    if (typeof y === 'number') return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/** Whether a guard applies to this loaded version: no ranges, or an unreadable version, applies. */
export function versionInRanges(version: string | null | undefined, ranges: [string, string][] | undefined): boolean {
  if (!ranges || !ranges.length || !version) return true;
  return ranges.some(([from, to]) => compareVersions(version, from) >= 0 && compareVersions(version, to) < 0);
}

// ---- Checks -----------------------------------------------------------------

const PROTO_TOKEN = /[A-Za-z0-9_$]+/g;
const MAX_NODES = 2000;
const MAX_DEPTH = 16;

function protoInString(s: string, found: Set<string>): void {
  if (!s.includes('__proto__') && !s.includes('prototype')) return;
  for (const t of s.match(PROTO_TOKEN) ?? []) {
    if (t === '__proto__' || t === 'prototype') found.add(t);
  }
}

const isPlain = (v: unknown): v is Record<string, unknown> => {
  if (!v || typeof v !== 'object') return false;
  const p = Object.getPrototypeOf(v);
  return p === Object.prototype || p === null || Array.isArray(v);
};

/**
 * Every polluting segment (`__proto__`, `prototype`) the value names: a
 * property path string, an array of segments (or of strings such as argv),
 * or an object tree's own keys. Bounded: 2000 nodes, depth 16.
 */
export function protoSegments(value: unknown): Set<string> {
  const found = new Set<string>();
  if (typeof value === 'string') {
    protoInString(value, found);
    return found;
  }
  if (!isPlain(value)) return found;
  const stack: [unknown, number][] = [[value, 0]];
  let nodes = 0;
  while (stack.length) {
    const [node, depth] = stack.pop()!;
    if (++nodes > MAX_NODES) break;
    if (typeof node === 'string') {
      protoInString(node, found);
      continue;
    }
    if (!isPlain(node) || depth > MAX_DEPTH) continue;
    if (Array.isArray(node)) {
      for (const el of node) if (typeof el === 'string' || isPlain(el)) stack.push([el, depth + 1]);
      continue;
    }
    for (const key of Object.keys(node)) {
      protoInString(key, found);
      const child = (node as Record<string, unknown>)[key];
      if (isPlain(child)) stack.push([child, depth + 1]);
    }
  }
  return found;
}

/** The first polluting segment the value names, or null. */
export function protoSegment(value: unknown): string | null {
  const [first] = protoSegments(value);
  return first ?? null;
}

/** Each string leaf (and, for objects, key) of a value, bounded; stops when `visit` returns true. */
function someString(value: unknown, visit: (s: string) => boolean, keys = false): boolean {
  if (typeof value === 'string') return visit(value);
  if (!isPlain(value)) return false;
  const stack: [unknown, number][] = [[value, 0]];
  let nodes = 0;
  while (stack.length) {
    const [node, depth] = stack.pop()!;
    if (++nodes > MAX_NODES) return false;
    if (typeof node === 'string') {
      if (visit(node)) return true;
      continue;
    }
    if (!isPlain(node) || depth > MAX_DEPTH) continue;
    if (Array.isArray(node)) {
      for (const el of node) stack.push([el, depth + 1]);
      continue;
    }
    for (const key of Object.keys(node)) {
      if (keys && visit(key)) return true;
      stack.push([(node as Record<string, unknown>)[key], depth + 1]);
    }
  }
  return false;
}

/** The first input of at least `min` characters the value (a string, or an object's string leaves) contains verbatim. */
export function inputIn(value: unknown, inputs: RaspInput[], min: number, accept?: (i: RaspInput) => boolean): RaspInput | undefined {
  let found: RaspInput | undefined;
  someString(value, (s) => {
    for (const i of inputs) {
      if (i.value.length >= min && i.value.length <= s.length && s.includes(i.value) && (!accept || accept(i))) {
        found = i;
        return true;
      }
    }
    return false;
  });
  return found;
}

export type GuardResult = { finding: boolean; input?: RaspInput; tainted: boolean };

/**
 * Runs one of the guard checks on the checked value. `inputs` null means no
 * request context. A finding without an input (proto outside a request) is
 * monitor-level only; the caller caps it.
 */
export function runGuardCheck(check: GuardCheck, g: Guard, value: unknown, inputs: RaspInput[] | null): GuardResult {
  if (!inputs) return { finding: check === 'proto' && protoSegment(value) !== null, tainted: false };
  if (!inputs.length) return { finding: false, tainted: false };
  let input: RaspInput | undefined;
  if (check === 'proto') {
    // Any segment the value names that came from input (not only the first one found).
    const segs = [...protoSegments(value)];
    if (segs.length) input = inputs.find((i) => segs.some((seg) => i.value.includes(seg) || i.key.includes(seg)));
  } else if (check === 'budget') {
    if (typeof value === 'string' && value.length > (g.maxLength as number)) {
      input = inputIn(value, inputs, Math.min(g.maxLength as number, INPUT_CUT));
    }
  } else if (check === 'input') {
    const re = g.pattern;
    input = inputIn(value, inputs, g.minLength, re ? (i) => re.test(i.value.slice(0, MAX_PATTERN_TEXT)) : undefined);
  }
  return { finding: Boolean(input), input, tainted: Boolean(input) || inputIn(value, inputs, TAINT_MIN) !== undefined };
}

// ---- Reachability -----------------------------------------------------------

export type GuardStats = { id: string; wrapped: boolean; version: string | null; calls: number; inputCalls: number; firstCallAt: string | null };
export type GuardReportEntry = Readonly<GuardStats>;

const stats = new Map<string, GuardStats>();
let inForce: string[] = [];

/** The counters of a guard id, kept for the life of the process (a new config keeps them). */
export function guardStats(id: string): GuardStats {
  let s = stats.get(id);
  if (!s) stats.set(id, (s = { id, wrapped: false, version: null, calls: 0, inputCalls: 0, firstCallAt: null }));
  return s;
}

/** The guards of the rule set in force: only they are reported; each starts unwrapped until applied. */
export function setGuardsInForce(ids: string[]): void {
  inForce = ids.slice(0, MAX_GUARDS);
  for (const id of inForce) {
    const s = guardStats(id);
    s.wrapped = false;
  }
}

/** The `guards` array of the components report (README "Reachability report"), at most 256 entries. */
export function guardReport(): GuardReportEntry[] {
  return inForce.map((id) => ({ ...guardStats(id) }));
}

/** Counts one call of a guarded function; the first call of any guard asks for a report. */
export function countCall(s: GuardStats): void {
  s.calls++;
  if (s.firstCallAt === null) {
    s.firstCallAt = new Date().toISOString();
    scheduleFirstCallReport();
  }
}

export const FIRST_CALL_SETTLE_MS = 5_000;
export const FIRST_CALL_EVERY_MS = 10 * 60 * 1000;
let send: ((entries: GuardReportEntry[]) => void) | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
let lastFirstCallReport = -Infinity;

/** Where reports go (the RASP reporter), or undefined to stop. Clears a pending first-call report. */
export function setGuardReportSink(fn: ((entries: GuardReportEntry[]) => void) | undefined): void {
  send = fn;
  if (timer) clearTimeout(timer);
  timer = undefined;
}

/** Sends the report now when guards are in force. Never throws. */
export function reportGuardsNow(): void {
  try {
    const entries = guardReport();
    if (send && entries.length) send(entries);
  } catch {
    // reporting never breaks the app
  }
}

/** The first call of a guard: one report after a short settle, at most once per 10 minutes. */
function scheduleFirstCallReport(): void {
  if (!send || timer) return;
  const wait = Math.max(FIRST_CALL_SETTLE_MS, lastFirstCallReport + FIRST_CALL_EVERY_MS - Date.now());
  timer = setTimeout(() => {
    timer = undefined;
    lastFirstCallReport = Date.now();
    reportGuardsNow();
  }, wait);
  timer.unref?.();
}

/** Tests: forget every counter and the debounce. */
export function resetGuards(): void {
  stats.clear();
  inForce = [];
  if (timer) clearTimeout(timer);
  timer = undefined;
  lastFirstCallReport = -Infinity;
}
