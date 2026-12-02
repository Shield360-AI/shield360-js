/**
 * Attack evidence (README "Attack evidence"): the detectors keep the
 * operation they saw, and the engine sends the input and the operation only
 * with the signed `snippets` flag, masked before they are cut and bounded,
 * with the code location on every event.
 */
import { detectArgv, detectCode, detectCommand, detectInclude, detectNoSql, detectPath, detectSql, detectSsrf } from '../detect';
import { configureEngine, EVIDENCE_LIMITS, handleFinding, maskEvidence, setEventSink, setRemoteConfig, TRUNCATED_MARKER, type RemoteConfig } from '../engine';
import type { Finding } from '../types';

const inp = (value: string, key = 'query.q') => [{ value, key, source: 'request' as const }];

describe('detectors keep the operation', () => {
  it('SQL, command, argv, path, SSRF, code, include and NoSQL findings carry what was about to run', () => {
    const sql = "SELECT * FROM users WHERE id = 1 OR 1=1";
    expect(detectSql(sql, inp('1 OR 1=1'))?.operation).toBe(sql);
    expect(detectCommand('ls /tmp; cat /etc/passwd', inp('/tmp; cat /etc/passwd'))?.operation).toBe('ls /tmp; cat /etc/passwd');
    expect(detectArgv(['/bin/sh', '-c', 'id'], inp('/bin/sh'))?.operation).toBe('/bin/sh -c id');
    expect(detectPath('/srv/app/../../etc/passwd', 'read', inp('../../etc/passwd'))?.operation).toBe('/srv/app/../../etc/passwd');
    expect(detectSsrf('http://169.254.169.254/latest/meta-data', inp('http://169.254.169.254/latest/meta-data'))?.operation).toBe('http://169.254.169.254/latest/meta-data');
    expect(detectCode('require("child_process").exec("id")', inp('require("child_process").exec("id")'))?.operation).toBe('require("child_process").exec("id")');
    expect(detectInclude('../../etc/passwd', inp('../../etc/passwd'))?.operation).toBe('../../etc/passwd');
    const doc = { user: { $ne: null } };
    expect(detectNoSql(doc, [{ $ne: null }], inp('x'))).toMatchObject({ rule: 'nosqli.operator', operation: JSON.stringify(doc) });
  });
  it('no finding, no operation', () => {
    expect(detectSql('SELECT 1', inp('hello world'))).toBeNull();
  });
});

describe('maskEvidence', () => {
  it('masks credentials before it cuts, and marks a value that did not fit', () => {
    expect(maskEvidence("' OR 1=1 -- password=hunter2", 2048)).toBe("' OR 1=1 -- password=***");
    const long = 'a'.repeat(5000);
    const out = maskEvidence(long, 2048);
    expect(out.length).toBe(2048);
    expect(out.endsWith(TRUNCATED_MARKER)).toBe(true);
    expect(maskEvidence('short', 2048)).toBe('short');
  });
  it('never leaves part of a credential that crosses the cut', () => {
    const value = `${'x '.repeat(1015)}token=abcdefghijklmnopqrstuvwxyz0123456789`;
    expect(maskEvidence(value, 2048)).not.toMatch(/abcdefghij/);
  });
});

describe('engine', () => {
  const events: any[] = [];
  const remote = (over: Partial<RemoteConfig> = {}): RemoteConfig => ({ version: 'v1', exp: Date.now() / 1000 + 3600, killSwitch: false, snippets: false, attacks: {}, rules: null, ...over });
  const finding: Finding = {
    attack: 'sql_injection',
    rule: 'sqli.userinput',
    input: { value: "1 OR 1=1 -- api_key=FAKEVALUE0001", key: 'query.id', source: 'request' },
    operation: "SELECT * FROM orders WHERE id = 1 OR 1=1 -- api_key=FAKEVALUE0001",
  };
  const attrs = (f: Finding) => {
    events.length = 0;
    handleFinding(f, 'pg.query');
    return events[0].attrs as Record<string, string>;
  };
  beforeEach(() => {
    configureEngine({ enabled: true, applicationName: 'orders-api', env: {} });
    setEventSink({ add: (e: any) => events.push(e) });
  });
  afterAll(() => {
    setEventSink(undefined);
    configureEngine({ enabled: false, applicationName: 'default', env: {} });
  });

  it('sends no payload or operation without the signed snippets flag', () => {
    const a = attrs(finding);
    expect(a['shield360.rasp.payload']).toBeUndefined();
    expect(a['shield360.rasp.operation']).toBeUndefined();
    expect(a['shield360.rasp.input_key']).toBe('query.id');
  });

  it('with snippets: true sends the input and the operation, credentials masked', () => {
    setRemoteConfig(remote({ snippets: true }));
    const a = attrs(finding);
    expect(a['shield360.rasp.payload']).toBe('1 OR 1=1 -- api_key=***');
    expect(a['shield360.rasp.operation']).toBe('SELECT * FROM orders WHERE id = 1 OR 1=1 -- api_key=***');
    expect(JSON.stringify(a)).not.toContain('FAKEVALUE0001');
    setRemoteConfig(undefined);
  });

  it('bounds the input and the operation and marks the cut', () => {
    setRemoteConfig(remote({ snippets: true }));
    const big: Finding = { ...finding, input: { value: 'union '.repeat(2_000), key: 'body.q', source: 'request' }, operation: `SELECT ${'name, '.repeat(2_000)}` };
    const a = attrs(big);
    expect(a['shield360.rasp.payload'].length).toBe(EVIDENCE_LIMITS.payload);
    expect(a['shield360.rasp.operation'].length).toBe(EVIDENCE_LIMITS.operation);
    expect(a['shield360.rasp.operation'].endsWith(TRUNCATED_MARKER)).toBe(true);
    setRemoteConfig(undefined);
  });

  it('a code location, when one is found, is path:line', () => {
    // Called from this test file: the test's own frame is the app's code.
    expect(attrs(finding)['shield360.rasp.location']).toMatch(/^[A-Za-z0-9_./@+~-]{1,240}:\d{1,7}$/);
  });
});
