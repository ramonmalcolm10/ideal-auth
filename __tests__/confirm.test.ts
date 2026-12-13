import { describe, it, expect, beforeEach, setSystemTime, afterEach } from 'bun:test';
import { createAuth } from '..';
import { unseal } from '../session/seal';
import type { CookieBridge, CookieOptions } from '../types';

const SECRET = 'a'.repeat(32);
type TestUser = { id: string; email: string };
const alice: TestUser = { id: '1', email: 'alice@example.com' };
const bob: TestUser = { id: '2', email: 'bob@example.com' };

function bridge() {
  const jar = new Map<string, string>();
  const b: CookieBridge & { jar: Map<string, string>; lastOptions?: CookieOptions } = {
    jar,
    get: (n) => jar.get(n),
    set(n, v, o) { jar.set(n, v); b.lastOptions = o; },
    delete: (n) => { jar.delete(n); },
  };
  return b;
}

function factory(cookie: CookieBridge, extra: Record<string, unknown> = {}) {
  return createAuth<TestUser>({
    secret: SECRET,
    cookie,
    resolveUser: async (id) => [alice, bob].find((u) => u.id === id) ?? null,
    ...extra,
  });
}

const T0 = new Date('2026-01-01T00:00:00Z');

describe('session confirmation (step-up)', () => {
  let jar: ReturnType<typeof bridge>;
  let auth: ReturnType<typeof factory>;

  beforeEach(() => {
    setSystemTime(T0);
    jar = bridge();
    auth = factory(jar);
  });
  afterEach(() => setSystemTime());

  it('is not confirmed after a plain login', async () => {
    await auth().login(alice);
    expect(await auth().isConfirmed()).toBe(false);
  });

  it('confirm() marks the session confirmed, same request and next request', async () => {
    await auth().login(alice);
    const a = auth();
    await a.confirm();
    expect(await a.isConfirmed()).toBe(true);
    expect(await auth().isConfirmed()).toBe(true); // fresh instance reads the cookie
  });

  it('expires after the default 15 minutes', async () => {
    await auth().login(alice);
    await auth().confirm();
    setSystemTime(new Date(T0.getTime() + 15 * 60_000));
    expect(await auth().isConfirmed()).toBe(true);
    setSystemTime(new Date(T0.getTime() + 15 * 60_000 + 1000));
    expect(await auth().isConfirmed()).toBe(false);
  });

  it('honours a custom window', async () => {
    await auth().login(alice);
    await auth().confirm();
    setSystemTime(new Date(T0.getTime() + 6 * 60_000));
    expect(await auth().isConfirmed(5 * 60_000)).toBe(false);
    expect(await auth().isConfirmed(60 * 60_000)).toBe(true);
  });

  it('rejects a confirmation stamped well in the future', async () => {
    await auth().login(alice);
    setSystemTime(new Date(T0.getTime() + 10 * 60_000));
    await auth().confirm();
    setSystemTime(T0);
    expect(await auth().isConfirmed()).toBe(false);
  });

  it('confirm() throws without a session', async () => {
    await expect(auth().confirm()).rejects.toThrow('confirm() requires a signed-in session');
  });

  it('isConfirmed() is false without a session', async () => {
    expect(await auth().isConfirmed()).toBe(false);
  });

  it('logout ends the confirmation', async () => {
    await auth().login(alice);
    await auth().confirm();
    await auth().logout();
    expect(await auth().isConfirmed()).toBe(false);
  });

  it('a new login does not inherit the previous confirmation', async () => {
    await auth().login(alice);
    await auth().confirm();
    await auth().login(bob); // e.g. another person signs in on the same browser
    expect(await auth().isConfirmed()).toBe(false);
    expect(await auth().id()).toBe('2');
  });

  it('clearConfirmation() keeps the session but drops the confirmation', async () => {
    await auth().login(alice);
    await auth().confirm();
    await auth().clearConfirmation();
    expect(await auth().isConfirmed()).toBe(false);
    expect(await auth().id()).toBe('1');
  });

  it('confirm() does not extend the session or change iat', async () => {
    await auth().login(alice);
    const before = (await unseal(jar.jar.get('ideal_session')!, SECRET))!;
    setSystemTime(new Date(T0.getTime() + 60_000));
    await auth().confirm();
    const after = (await unseal(jar.jar.get('ideal_session')!, SECRET))!;
    expect(after.iat).toBe(before.iat);
    expect(after.exp).toBe(before.exp);
    expect(jar.lastOptions?.maxAge).toBe(before.exp - Math.floor(Date.now() / 1000));
  });

  it('touch() keeps the confirmation', async () => {
    const short = factory(jar, { session: { maxAge: 600 } });
    await short().login(alice);
    await short().confirm();
    setSystemTime(new Date(T0.getTime() + 301_000)); // past halfway
    await short().touch();
    const p = (await unseal(jar.jar.get('ideal_session')!, SECRET))!;
    expect(p.cat).toBe(Math.floor(T0.getTime() / 1000));
    expect(await short().isConfirmed(10 * 60_000)).toBe(true);
  });

  it('respects validateSession: a revoked session is not confirmed', async () => {
    let valid = true;
    const revocable = factory(jar, { validateSession: () => valid });
    await revocable().login(alice);
    await revocable().confirm();
    valid = false;
    expect(await revocable().isConfirmed()).toBe(false);
  });

  it('works in sessionFields mode', async () => {
    const cookieAuth = createAuth<TestUser>({ secret: SECRET, cookie: jar, sessionFields: ['email'] });
    await cookieAuth().login(alice);
    await cookieAuth().confirm();
    expect(await cookieAuth().isConfirmed()).toBe(true);
    expect((await cookieAuth().user())?.email).toBe('alice@example.com');
  });

  describe('remember: false (browser-session cookie)', () => {
    it('confirm() keeps it a browser-session cookie', async () => {
      await auth().login(alice, { remember: false });
      await auth().confirm();
      expect(jar.lastOptions?.maxAge).toBeUndefined();
    });

    it('touch() keeps it a browser-session cookie', async () => {
      const short = factory(jar, { session: { maxAge: 600 } });
      await short().login(alice, { remember: false });
      setSystemTime(new Date(T0.getTime() + 301_000));
      await short().touch();
      expect(jar.lastOptions?.maxAge).toBeUndefined();
      expect(await short().check()).toBe(true);
    });
  });
});
