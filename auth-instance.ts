import { randomUUID } from 'node:crypto';
import type {
  AnyUser,
  AttemptResult,
  AuthInstance,
  ConfigurableCookieOptions,
  CookieBridge,
  HashInstance,
  LoginOptions,
  SessionInfo,
  SessionPayload,
  SessionStore,
  SessionUser,
  StoredSession,
} from './types.js';
import { seal, sealPointer, unseal, unsealPointer } from './session/seal.js';
import { buildCookieOptions } from './session/cookie.js';

const DEFAULT_CONFIRM_MAX_AGE_MS = 15 * 60 * 1000;
// Tolerate a confirmation stamped slightly "in the future" by a server whose
// clock runs ahead of this one; anything beyond that is not a recent confirm.
const CLOCK_SKEW_MS = 60 * 1000;

// Equalize attempt() timing between user-found and user-missing paths by always
// running hash.verify(). The dummy hash is cached per HashInstance so repeated
// misses match the cost of a real verify.
const dummyHashCache = new WeakMap<HashInstance, Promise<string>>();
function getDummyHash(hash: HashInstance): Promise<string> {
  let p = dummyHashCache.get(hash);
  if (!p) {
    p = hash.make('__ideal-auth-dummy__');
    dummyHashCache.set(hash, p);
  }
  return p;
}

/** The session as this module works with it. `sid` is set only with a session.store. */
type ActiveSession = SessionPayload & { sid?: string };

const toSeconds = (value: Date | string) => Math.floor(new Date(value).getTime() / 1000);

interface AuthInstanceDeps<
  TUser extends AnyUser,
  TSession extends StoredSession,
  TExtra,
> {
  secret: string;
  cookie: CookieBridge;
  cookieName: string;
  maxAge: number;
  rememberMaxAge: number;
  cookieOptions: ConfigurableCookieOptions;
  autoTouch: boolean;
  validateSession?: (session: SessionInfo) => boolean | Promise<boolean>;
  store?: SessionStore<TSession, TExtra>;
  resolveUser?: (id: string) => Promise<TUser | null | undefined>;
  sessionFields?: (keyof TUser & string)[];
  hash?: HashInstance;
  resolveUserByCredentials?: (
    credentials: Record<string, any>,
  ) => Promise<AnyUser | null | undefined>;
  credentialKey: string;
  passwordField: string;
  attemptUser?: (credentials: Record<string, any>) => Promise<TUser | null | undefined>;
}

export function createAuthInstance<
  TUser extends AnyUser,
  TSession extends StoredSession = StoredSession,
  TExtra = Record<string, unknown>,
>(
  deps: AuthInstanceDeps<TUser, TSession, TExtra>,
): AuthInstance<TUser, TSession, TExtra> {
  const { store } = deps;
  let cachedPayload: ActiveSession | null | undefined;
  // The store's own row for session(). undefined = not loaded, or changed since.
  let cachedRow: TSession | null | undefined;
  let cachedUser: SessionUser<TUser> | null | undefined;

  let didAutoTouch = false;

  function validateSecret(): void {
    if (!deps.secret || deps.secret.length < 32) {
      throw new Error('secret must be at least 32 characters');
    }
  }

  /** Load the session a cookie points to. No row, or an expired one, means signed out. */
  async function loadFromStore(
    raw: string,
    from: SessionStore<TSession, TExtra>,
  ): Promise<ActiveSession | null> {
    const pointer = await unsealPointer(raw, deps.secret);
    if (!pointer) return null;

    const row = (await from.find(pointer.sid)) ?? null;
    if (!row) return null;

    const exp = toSeconds(row.expiresAt);
    // Written so that an invalid date (NaN) counts as expired.
    if (!(exp > Date.now() / 1000)) return null;

    cachedRow = row;
    return {
      sid: pointer.sid,
      uid: String(row.userId),
      iat: toSeconds(row.createdAt),
      exp,
      ttl: pointer.ttl,
      ...(row.confirmedAt && { cat: toSeconds(row.confirmedAt) }),
      ...(pointer.ses && { ses: pointer.ses }),
    };
  }

  /** The session id in this browser's cookie, whether or not its row still exists. */
  async function currentSessionId(): Promise<string | undefined> {
    if (cachedPayload?.sid) return cachedPayload.sid;
    const raw = await deps.cookie.get(deps.cookieName);
    return raw ? (await unsealPointer(raw, deps.secret))?.sid : undefined;
  }

  function isPastHalfway(session: ActiveSession): boolean {
    const now = Math.floor(Date.now() / 1000);
    // With a store each renewal is a database write, so measure from the last
    // renewal, not from login. Otherwise every request past the first halfway
    // point would write.
    return store
      ? session.exp - now <= session.ttl / 2
      : now - session.iat >= session.ttl / 2;
  }

  async function readSession(): Promise<ActiveSession | null> {
    // Fail closed on reads — no secret means no session, not an error
    if (!deps.secret || deps.secret.length < 32) {
      cachedPayload = null;
      return null;
    }
    if (cachedPayload !== undefined) return cachedPayload;

    const raw = await deps.cookie.get(deps.cookieName);
    if (!raw) {
      cachedPayload = null;
      return null;
    }

    // Cached only once fully checked: a parallel or later call on this instance
    // must not see a session that validateSession hasn't approved.
    const session: ActiveSession | null = store
      ? await loadFromStore(raw, store)
      : await unseal(raw, deps.secret);

    // Server-side revocation check — false means "treat as logged out".
    // Errors propagate: a failing lookup should surface, not silently
    // resolve to either logged-in or logged-out.
    if (session && deps.validateSession) {
      const valid = await deps.validateSession({
        uid: session.uid,
        issuedAt: new Date(session.iat * 1000),
        expiresAt: new Date(session.exp * 1000),
      });
      if (!valid) {
        cachedPayload = null;
        return null;
      }
    }

    cachedPayload = session;

    // Auto-touch: reseal past halfway when enabled
    if (deps.autoTouch && session && !didAutoTouch && isPastHalfway(session)) {
      await resealSession(session);
    }

    return cachedPayload;
  }

  async function resealSession(session: ActiveSession): Promise<void> {
    didAutoTouch = true;
    const now = Math.floor(Date.now() / 1000);
    const exp = now + session.ttl;
    if (store && session.sid) {
      await store.update(session.sid, { expiresAt: new Date(exp * 1000) });
      cachedRow = undefined;
    }
    await writePayload({
      ...session, // keeps uid, iat (for passwordChangedAt checks), ttl, data, cat, ses
      exp,
    });
  }

  /** Record or clear the confirmation time, wherever the session lives. */
  async function writeConfirmation(session: ActiveSession, at: Date | null): Promise<void> {
    const { cat: _, ...rest } = session;
    const next: ActiveSession = at ? { ...rest, cat: toSeconds(at) } : rest;
    if (store && session.sid) {
      await store.update(session.sid, { confirmedAt: at });
      cachedRow = undefined;
      cachedPayload = next; // nothing in the cookie changed
      return;
    }
    await writePayload(next);
  }

  function sealCookie(payload: ActiveSession): Promise<string> {
    const { sid, ...cookieSession } = payload;
    return sid
      ? sealPointer({ sid, exp: payload.exp, ttl: payload.ttl, ses: payload.ses }, deps.secret)
      : seal(cookieSession, deps.secret);
  }

  /** Seal and set an existing session's payload, keeping its cookie lifetime. */
  async function writePayload(payload: ActiveSession): Promise<void> {
    const sealed = await sealCookie(payload);
    // A browser-session cookie (remember: false) stays one: no maxAge.
    const maxAge = payload.ses
      ? undefined
      : payload.exp - Math.floor(Date.now() / 1000);
    await deps.cookie.set(
      deps.cookieName,
      sealed,
      buildCookieOptions(maxAge, deps.cookieOptions),
    );
    cachedPayload = payload;
  }

  async function clearCookie(): Promise<void> {
    await deps.cookie.delete(deps.cookieName);
    // Bridge delete(name) implementations typically clear with default
    // path '/' and no domain — when a custom path/domain is configured,
    // also overwrite with an expired empty cookie under those attributes
    // so the real session cookie is actually removed.
    if (deps.cookieOptions.path || deps.cookieOptions.domain) {
      await deps.cookie.set(
        deps.cookieName,
        '',
        buildCookieOptions(0, deps.cookieOptions),
      );
    }
  }

  function pickSessionData(user: TUser): Record<string, unknown> | undefined {
    if (!deps.sessionFields) return undefined;

    const data: Record<string, unknown> = {};
    for (const field of deps.sessionFields) {
      if (field !== 'id' && field in user) {
        data[field] = user[field];
      }
    }
    return Object.keys(data).length > 0 ? data : undefined;
  }

  async function writeSession(
    user: TUser,
    options?: LoginOptions<TExtra>,
  ): Promise<void> {
    validateSecret();
    if (options?.session !== undefined && !store) {
      throw new Error('login({ session }) requires session.store');
    }
    const maxAge = options?.remember ? deps.rememberMaxAge : deps.maxAge;
    const now = Math.floor(Date.now() / 1000);
    const payload: ActiveSession = {
      ...(store && { sid: randomUUID() }),
      uid: String(user.id),
      iat: now,
      exp: now + maxAge,
      ttl: maxAge,
      data: pickSessionData(user),
      ...(options?.remember === false && { ses: true as const }),
    };

    if (store && payload.sid) {
      const previousId = await currentSessionId();
      await store.create(
        {
          id: payload.sid,
          userId: payload.uid,
          // Full precision, unlike iat: session limits sort by this, and logins
          // in the same second must not tie.
          createdAt: new Date(),
          expiresAt: new Date(payload.exp * 1000),
        },
        options?.session,
      );
      // This browser's old session is being replaced, so don't leave it usable.
      if (previousId) await store.delete(previousId);
      cachedRow = undefined;
    }

    const sealed = await sealCookie(payload);
    const opts = options?.remember === false
      ? buildCookieOptions(undefined, deps.cookieOptions)
      : buildCookieOptions(maxAge, deps.cookieOptions);
    await deps.cookie.set(deps.cookieName, sealed, opts);

    cachedPayload = payload;
    // Always coerce id to string so the same-request login path matches the
    // cross-request read path (cookie ids are always strings).
    if (deps.sessionFields) {
      // sessionFields mode: cache only the picked fields. No data means the
      // user object had none of the declared fields — cache null to match
      // the cross-request read path, which treats data-less cookies as
      // logged out (can't satisfy the TUser contract without the fields).
      cachedUser = payload.data
        ? ({ ...payload.data, id: payload.uid } as SessionUser<TUser>)
        : null;
    } else {
      // resolveUser mode: strip the password field from cache
      const { [deps.passwordField]: _, ...safeUser } = user as Record<string, any>;
      cachedUser = { ...safeUser, id: payload.uid } as SessionUser<TUser>;
    }
  }

  /**
   * The one implementation behind both `attempt()` and `attemptWithReason()`.
   *
   * Ordering here is load-bearing: hash.verify() runs unconditionally, before
   * any branch that could return early, so a caller who only logs the reason
   * still gets the constant-time property it never asked to give up.
   */
  async function runAttempt(
    credentials: Record<string, any>,
    options?: LoginOptions<TExtra>,
  ): Promise<AttemptResult> {
    // Escape hatch: attemptUser handles everything
    if (deps.attemptUser) {
      const user = await deps.attemptUser(credentials);
      if (!user) return { ok: false, reason: 'rejected' };
      await writeSession(user, options);
      return { ok: true };
    }

    // Laravel-style: strip password, resolve user, verify hash
    if (deps.hash && deps.resolveUserByCredentials) {
      const { [deps.credentialKey]: password, ...lookup } = credentials;
      // Coerce non-string passwords (missing, arrays from query strings, etc.)
      // to '' so the flow returns false instead of throwing — and still runs
      // the verify below to keep timing uniform.
      const plaintext = typeof password === 'string' ? password : '';
      const dbUser = await deps.resolveUserByCredentials(lookup);

      // Run verify even on miss against a dummy hash — prevents user enumeration via timing
      const rawStoredHash = dbUser
        ? (dbUser as Record<string, any>)[deps.passwordField]
        : undefined;
      const storedHash = typeof rawStoredHash === 'string' && rawStoredHash
        ? rawStoredHash
        : undefined;
      const hashToCheck = storedHash ?? (await getDummyHash(deps.hash));
      const ok = await deps.hash.verify(plaintext, hashToCheck);

      if (!dbUser) return { ok: false, reason: 'no_user' };
      if (!storedHash) return { ok: false, reason: 'no_password' };
      if (!plaintext || !ok) return { ok: false, reason: 'bad_password' };

      await writeSession(dbUser as TUser, options);
      return { ok: true };
    }

    throw new Error(
      'Provide either attemptUser() or both hash + resolveUserByCredentials in config to use attempt()',
    );
  }

  return {
    async login(user: TUser, options?: LoginOptions<TExtra>): Promise<void> {
      await writeSession(user, options);
    },

    async loginById(id: string, options?: LoginOptions<TExtra>): Promise<void> {
      if (!deps.resolveUser) {
        throw new Error('loginById requires resolveUser — use login(user) instead when using sessionFields');
      }
      const user = await deps.resolveUser(id);
      if (!user) throw new Error('Login failed');
      await writeSession(user, options);
    },

    async attempt(credentials: Record<string, any>, options?: LoginOptions<TExtra>): Promise<boolean> {
      // Stays a boolean forever. Widening this return type would turn every
      // `if (!await attempt())` in every downstream app into a permanently
      // false branch — an object is always truthy — and log everyone in
      // without a type error at the call site. Use attemptWithReason().
      return (await runAttempt(credentials, options)).ok;
    },

    async attemptWithReason(
      credentials: Record<string, any>,
      options?: LoginOptions<TExtra>,
    ): Promise<AttemptResult> {
      return runAttempt(credentials, options);
    },

    async logout(): Promise<void> {
      try {
        const sid = store && (await currentSessionId());
        if (store && sid) await store.delete(sid);
      } finally {
        // Even if the store fails, this browser is signed out. The error still
        // reaches the caller, since the row may have survived.
        await clearCookie();
        cachedPayload = null;
        cachedUser = null;
        cachedRow = null;
      }
    },

    async check(): Promise<boolean> {
      const session = await readSession();
      return session !== null;
    },

    async user(): Promise<SessionUser<TUser> | null> {
      if (cachedUser !== undefined) return cachedUser;

      const session = await readSession();
      if (!session) {
        cachedUser = null;
        return null;
      }

      // Cookie-backed: reconstruct user from session data. Data-less cookies
      // (e.g. sealed under a resolveUser config) return null — forces re-login
      // rather than returning a user missing the declared fields.
      if (deps.sessionFields && session.data) {
        cachedUser = { ...session.data, id: session.uid } as SessionUser<TUser>;
        return cachedUser;
      }

      // Database-backed: resolve user via callback, then normalize id to string
      if (deps.resolveUser) {
        const resolved = await deps.resolveUser(session.uid);
        if (!resolved) {
          cachedUser = null;
          return null;
        }
        cachedUser = { ...resolved, id: String(resolved.id) } as SessionUser<TUser>;
        return cachedUser;
      }

      cachedUser = null;
      return cachedUser;
    },

    async id(): Promise<string | null> {
      const session = await readSession();
      return session?.uid ?? null;
    },

    async session(): Promise<TSession | null> {
      if (!store) throw new Error('session() requires session.store');
      const session = await readSession();
      if (!session?.sid) return null;
      cachedRow ??= (await store.find(session.sid)) ?? null;
      return cachedRow;
    },

    async hasSessionCookie(): Promise<boolean> {
      if (!deps.secret || deps.secret.length < 32) return false;
      const raw = await deps.cookie.get(deps.cookieName);
      if (!raw) return false;
      return (await (store ? unsealPointer : unseal)(raw, deps.secret)) !== null;
    },

    async confirm(): Promise<void> {
      const session = await readSession();
      if (!session) throw new Error('confirm() requires a signed-in session');
      await writeConfirmation(session, new Date());
    },

    async isConfirmed(maxAgeMs: number = DEFAULT_CONFIRM_MAX_AGE_MS): Promise<boolean> {
      const session = await readSession();
      if (!session?.cat) return false;
      const ageMs = Date.now() - session.cat * 1000;
      return ageMs >= -CLOCK_SKEW_MS && ageMs <= maxAgeMs;
    },

    async clearConfirmation(): Promise<void> {
      const session = await readSession();
      if (!session?.cat) return;
      await writeConfirmation(session, null);
    },

    async touch(): Promise<void> {
      const session = await readSession();
      if (!session) return;
      if (didAutoTouch) return; // already resealed by autoTouch on this request

      // autoTouch enabled: reseal immediately (user opted in to cookie writes)
      // autoTouch disabled: only reseal past halfway (conservative)
      if (!deps.autoTouch && !isPastHalfway(session)) return;

      await resealSession(session);
    },
  };
}
