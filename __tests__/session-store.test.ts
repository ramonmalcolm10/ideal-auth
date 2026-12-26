import { describe, it, expect, beforeEach, setSystemTime, afterEach } from 'bun:test';
import { createAuth } from '..';
import { unsealData } from 'iron-session';
import type { CookieBridge, CookieOptions, NewSession, SessionChanges } from '../types';

const SECRET = 'a'.repeat(32);
const DAY = 86_400_000;
const T0 = new Date('2026-01-01T00:00:00Z');
const at = (ms: number) => setSystemTime(new Date(T0.getTime() + ms));

type User = { id: string; email: string };
const alice: User = { id: '1', email: 'alice@example.com' };
type Extra = { loginMethod?: string };
type Row = NewSession & { confirmedAt: Date | null; device: string; loginMethod?: string };

function bridge() {
  const jar = new Map<string, string>();
  const b: CookieBridge & { jar: typeof jar; sets: number; last?: CookieOptions } = {
    jar, sets: 0,
    get: (n) => jar.get(n),
    set(n, v, o) { jar.set(n, v); b.last = o; b.sets++; },
    delete: (n) => { jar.delete(n); },
  };
  return b;
}

// A class, so a store that relies on `this` is covered too.
class MemoryStore {
  rows = new Map<string, Row>();
  calls: string[] = [];
  failOn?: string;
  private hit(name: string) {
    this.calls.push(name);
    if (this.failOn === name) throw new Error(`${name} failed`);
  }
  async create(s: NewSession, extra?: Extra) {
    this.hit('create');
    this.rows.set(s.id, { ...s, confirmedAt: null, device: 'Firefox', ...extra });
  }
  async find(id: string) {
    this.hit('find');
    const row = this.rows.get(id);
    return row ? { ...row } : null;
  }
  async update(id: string, changes: SessionChanges) {
    this.hit('update');
    const row = this.rows.get(id);
    if (row) Object.assign(row, changes);
  }
  async delete(id: string) { this.hit('delete'); this.rows.delete(id); }
}

function setup(session: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) {
  const cookie = bridge();
  const store = new MemoryStore();
  const auth = createAuth<User, Row, Extra>({
    secret: SECRET, cookie, session: { ...session, store },
    resolveUser: async (id) => (id === alice.id ? alice : null),
    ...extra,
  });
  return { cookie, store, auth };
}

describe('session.store', () => {
  let t: ReturnType<typeof setup>;
  beforeEach(() => { setSystemTime(T0); t = setup(); });
  afterEach(() => setSystemTime());
  const onlyRow = () => [...t.store.rows.values()][0]!;

  it('login creates a row with the extra columns', async () => {
    await t.auth().login(alice, { session: { loginMethod: 'google' } });
    expect(t.store.rows.size).toBe(1);
    expect(onlyRow()).toMatchObject({ userId: '1', createdAt: T0, loginMethod: 'google' });
    expect(onlyRow().expiresAt).toEqual(new Date(T0.getTime() + 7 * DAY));
    expect((await t.auth().user())?.email).toBe(alice.email);
  });

  it('createdAt keeps milliseconds, so logins in the same second can be ordered', async () => {
    at(123);
    await t.auth().login(alice);
    expect(onlyRow().createdAt.getMilliseconds()).toBe(123);
    expect(await t.auth().check()).toBe(true);
  });

  it('the cookie holds the id and its lifetime, nothing about the user', async () => {
    await t.auth().login(alice);
    const data = await unsealData<Record<string, unknown>>(t.cookie.jar.get('ideal_session')!, { password: SECRET });
    expect(Object.keys(data).sort()).toEqual(['exp', 'sid', 'ttl']);
    expect(data.sid).toBe(onlyRow().id);
  });

  it('session() returns the full row, before and after a new request', async () => {
    const a = t.auth();
    await a.login(alice, { session: { loginMethod: 'passkey' } });
    expect((await a.session())?.loginMethod).toBe('passkey');
    expect((await t.auth().session())?.device).toBe('Firefox');
  });

  it('looks the session up once per request', async () => {
    await t.auth().login(alice);
    t.store.calls = [];
    const a = t.auth();
    await a.check(); await a.id(); await a.user(); await a.session();
    expect(t.store.calls).toEqual(['find']);
  });

  it('deleting the row signs that device out', async () => {
    await t.auth().login(alice);
    t.store.rows.clear();
    const a = t.auth();
    expect(await a.check()).toBe(false);
    expect(await a.user()).toBeNull();
    expect(await a.session()).toBeNull();
  });

  it('hasSessionCookie() never touches the store and rejects forged or expired cookies', async () => {
    expect(await t.auth().hasSessionCookie()).toBe(false);
    await t.auth().login(alice);
    t.store.calls = [];
    expect(await t.auth().hasSessionCookie()).toBe(true);
    t.store.rows.clear();
    expect(await t.auth().hasSessionCookie()).toBe(true); // documented: revocation isn't seen
    expect(t.store.calls).toEqual([]);
    at(8 * DAY);
    expect(await t.auth().hasSessionCookie()).toBe(false);
    t.cookie.jar.set('ideal_session', 'forged');
    expect(await t.auth().hasSessionCookie()).toBe(false);
  });

  it('a raw session id is not accepted as a cookie', async () => {
    await t.auth().login(alice);
    t.cookie.jar.set('ideal_session', onlyRow().id);
    expect(await t.auth().check()).toBe(false);
  });

  it('respects an expiry shortened in the database, and treats a bad date as expired', async () => {
    await t.auth().login(alice);
    onlyRow().expiresAt = new Date(T0.getTime() - 1000);
    expect(await t.auth().check()).toBe(false);
    onlyRow().expiresAt = new Date('nonsense');
    expect(await t.auth().check()).toBe(false);
  });

  it('logout deletes the row and the cookie', async () => {
    await t.auth().login(alice);
    const a = t.auth();
    await a.logout();
    expect(t.store.rows.size).toBe(0);
    expect(t.cookie.jar.size).toBe(0);
    expect(await a.session()).toBeNull();
  });

  it('logout clears the cookie even if delete fails, and reports the error', async () => {
    await t.auth().login(alice);
    t.store.failOn = 'delete';
    expect(t.auth().logout()).rejects.toThrow('delete failed');
    await new Promise((r) => setTimeout(r, 5));
    expect(t.cookie.jar.size).toBe(0);
  });

  it('login fails without a cookie if create fails', async () => {
    t.store.failOn = 'create';
    const a = t.auth();
    await expect(a.login(alice)).rejects.toThrow('create failed');
    expect(t.cookie.jar.size).toBe(0);
    expect(await a.check()).toBe(false);
  });

  it('logging in again replaces this browser\'s row, not other devices', async () => {
    await t.auth().login(alice);
    const first = onlyRow().id;
    await t.store.create({ id: 'phone', userId: '1', createdAt: T0, expiresAt: new Date(T0.getTime() + DAY) });
    await t.auth().login(alice);
    expect(t.store.rows.has(first)).toBe(false);
    expect(t.store.rows.has('phone')).toBe(true);
    expect(t.store.rows.size).toBe(2);
  });

  it('touch() extends row and cookie past halfway, and only writes once per half', async () => {
    await t.auth().login(alice);
    at(1 * DAY); await t.auth().touch();
    expect(t.store.calls).not.toContain('update');
    at(4 * DAY); await t.auth().touch();
    expect(onlyRow().expiresAt).toEqual(new Date(T0.getTime() + 11 * DAY));
    expect(onlyRow().createdAt).toEqual(T0);
    t.store.calls = [];
    at(5 * DAY); await t.auth().touch();
    expect(t.store.calls).toEqual(['find']);
    at(10 * DAY);
    expect(await t.auth().check()).toBe(true); // the cookie was extended as well
  });

  it('autoTouch extends on read', async () => {
    t = setup({ autoTouch: true });
    await t.auth().login(alice);
    at(4 * DAY);
    const a = t.auth();
    expect((await a.session())?.expiresAt).toEqual(new Date(T0.getTime() + 11 * DAY));
  });

  it('touch() cannot bring back a session revoked during the request', async () => {
    await t.auth().login(alice);
    at(4 * DAY);
    const a = t.auth();
    await a.check();
    t.store.rows.clear();
    await a.touch();
    expect(await t.auth().check()).toBe(false);
  });

  it('confirm() is stored in the row, without writing the cookie', async () => {
    await t.auth().login(alice);
    const sets = t.cookie.sets;
    await t.auth().confirm();
    expect(onlyRow().confirmedAt).toEqual(T0);
    expect(await t.auth().isConfirmed()).toBe(true);
    await t.auth().clearConfirmation();
    expect(onlyRow().confirmedAt).toBeNull();
    expect(await t.auth().isConfirmed()).toBe(false);
    expect(t.cookie.sets).toBe(sets);
  });

  it('remember: true lasts 30 days; remember: false stays a browser-session cookie', async () => {
    await t.auth().login(alice, { remember: true });
    expect(onlyRow().expiresAt).toEqual(new Date(T0.getTime() + 30 * DAY));
    await t.auth().login(alice, { remember: false });
    expect(t.cookie.last?.maxAge).toBeUndefined();
    at(4 * DAY); await t.auth().touch();
    expect(t.cookie.last?.maxAge).toBeUndefined();
  });

  it('accepts ISO strings and numeric user ids from the store', async () => {
    await t.auth().login(alice);
    const row = onlyRow() as unknown as Record<string, unknown>;
    row.userId = 1;
    row.createdAt = (row.createdAt as Date).toISOString();
    row.expiresAt = (row.expiresAt as Date).toISOString();
    expect(await t.auth().id()).toBe('1');
  });

  it('still runs validateSession', async () => {
    t = setup({}, { validateSession: () => false });
    await t.auth().login(alice);
    expect(await t.auth().check()).toBe(false);
    expect(await t.auth().session()).toBeNull();
  });

  it('cookies from the two modes are not interchangeable', async () => {
    const plain = createAuth<User>({ secret: SECRET, cookie: t.cookie, resolveUser: async () => alice });
    await plain().login(alice);
    expect(await t.auth().check()).toBe(false);
    expect(await t.auth().hasSessionCookie()).toBe(false);
    await t.auth().login(alice);
    expect(await plain().check()).toBe(false);
  });

  it('requires all four functions, and resolveUser', () => {
    const base = { secret: SECRET, cookie: bridge() };
    expect(() => createAuth({ ...base, resolveUser: async () => alice, session: { store: { create() {}, find: () => null } } } as never))
      .toThrow('session.store is missing: update, delete');
    expect(() => createAuth({ ...base, sessionFields: ['email'], session: { store: t.store } } as never))
      .toThrow('session.store requires resolveUser');
  });
});

describe('without a session.store', () => {
  const make = (extra: Record<string, unknown> = {}) => {
    const cookie = bridge();
    return createAuth<User>({ secret: SECRET, cookie, resolveUser: async () => alice, ...extra });
  };

  it('hasSessionCookie() works and skips validateSession', async () => {
    const auth = make({ validateSession: () => false });
    await auth().login(alice);
    expect(await auth().hasSessionCookie()).toBe(true);
    expect(await auth().check()).toBe(false);
  });

  it('session() and login({ session }) throw instead of being ignored', async () => {
    const auth = make();
    await expect(auth().session()).rejects.toThrow('requires session.store');
    await expect(auth().login(alice, { session: { a: 1 } })).rejects.toThrow('requires session.store');
  });

  it('parallel calls all wait for validateSession', async () => {
    const auth = make({ validateSession: async () => { await new Promise((r) => setTimeout(r, 5)); return false; } });
    await auth().login(alice);
    const a = auth();
    const first = a.check();
    await new Promise((r) => setTimeout(r, 2));
    expect(await Promise.all([first, a.check(), a.id()])).toEqual([false, false, null]);
  });
});

// Types: inferred from the store when no generics are given.
async function _types() {
  const auth = createAuth({
    secret: SECRET, cookie: bridge(),
    resolveUser: async (_id: string) => alice as User | null,
    session: { store: {
      create: async (_s: NewSession, _extra?: { loginMethod?: string }) => {},
      find: async (_id: string) => null as Row | null,
      update: async () => {}, delete: async () => {},
    } },
  });
  const device: string | undefined = (await auth().session())?.device;
  await auth().login(alice, { session: { loginMethod: 'google' } });
  // @ts-expect-error unknown column
  await auth().login(alice, { session: { nope: 1 } });
  return device;
}
void _types;
