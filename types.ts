export type AnyUser = { id: string | number; [key: string]: any };

/**
 * The shape of a user as returned by `auth().user()`.
 *
 * Session ids are always stored as strings (cookies can only carry strings),
 * so `user()` always returns `id` as `string`, even if your `TUser` declared
 * `id: number`. Other fields pass through unchanged.
 *
 * If your database uses numeric ids, narrow back to `number` at the point
 * you actually need it: `Number((await auth().user())?.id)`.
 */
export type SessionUser<TUser extends AnyUser> = Omit<TUser, 'id'> & { id: string };

export interface CookieOptions {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'lax' | 'strict' | 'none';
  path?: string;
  maxAge?: number;
  expires?: Date;
  domain?: string;
}

/** Options exposed to consumers — `httpOnly` is always forced to `true` internally. */
export type ConfigurableCookieOptions = Omit<CookieOptions, 'httpOnly'>;

export interface CookieBridge {
  get(name: string): Promise<string | undefined> | string | undefined;
  set(
    name: string,
    value: string,
    options: CookieOptions,
  ): Promise<void> | void;
  delete(name: string): Promise<void> | void;
}

export interface SessionPayload {
  uid: string;
  iat: number;
  exp: number;
  ttl: number;  // original maxAge in seconds — preserved across touches
  data?: Record<string, unknown>;
  /** When the user last confirmed it's them (unix seconds). Set by `confirm()`. */
  cat?: number;
  /** Browser-session cookie (`remember: false`): reseals must not add a maxAge. */
  ses?: true;
}

export interface LoginOptions<TExtra = Record<string, unknown>> {
  remember?: boolean;
  /**
   * Extra columns for this session, passed as the second argument to
   * `session.store.create`. Requires a `session.store`.
   */
  session?: TExtra;
}

/** What ideal-auth gives `session.store.create`. Save all of it, under any column names. */
export interface NewSession {
  /** Random UUID. Not a secret: the cookie holds it encrypted, so knowing it isn't enough to sign in. */
  id: string;
  userId: string;
  createdAt: Date;
  expiresAt: Date;
}

/**
 * What `session.store.find` must return, plus any columns of your own.
 * ISO strings are accepted for stores that serialize dates, such as Redis.
 */
export interface StoredSession {
  userId: string | number;
  createdAt: Date | string;
  expiresAt: Date | string;
  /** Needed only if you use `confirm()`. Without it, `isConfirmed()` is always false on later requests. */
  confirmedAt?: Date | string | null;
}

/** Only the fields being changed are present. */
export interface SessionChanges {
  expiresAt?: Date;
  confirmedAt?: Date | null;
}

/**
 * Keeps sessions in your database. You provide the queries; ideal-auth calls
 * them on login, logout, reads, `touch()` and `confirm()`. All four are required.
 */
export interface SessionStore<
  TSession extends StoredSession = StoredSession,
  TExtra = Record<string, unknown>,
> {
  /** Insert the session. `extra` is what the caller passed as `login(user, { session })`. Throwing fails the login. */
  create(session: NewSession, extra?: TExtra): unknown;
  /** Return the session, or null if it doesn't exist. No row means signed out. */
  find(id: string): Promise<TSession | null | undefined> | TSession | null | undefined;
  /** Update an existing session. Must not create one: it may have been revoked meanwhile. */
  update(id: string, changes: SessionChanges): unknown;
  /** Delete the session. Must not throw if it's already gone. */
  delete(id: string): unknown;
}

/**
 * Why an attempt failed.
 *
 * `attempt()` computes this and throws it away. `attemptWithReason()` hands it
 * back instead — no second lookup, because the resolve already happened.
 *
 * Reasons are facts, not messages. Three of the four confirm whether an address
 * is registered, so showing them to an anonymous visitor is a disclosure
 * decision that belongs to the application: gate it behind a probe budget, or
 * don't show it. `bad_password` is the one that must never reach a screen in
 * any form — that a password was close is the single thing a login must not
 * confirm.
 */
export type AttemptFailure =
  /** Nothing matched the lookup. */
  | 'no_user'
  /** The account exists but has no password set — a social or passkey signup. */
  | 'no_password'
  /** The password did not match. */
  | 'bad_password'
  /** `attemptUser()` declined. Why is that callback's business, not ours. */
  | 'rejected';

/**
 * No user is returned on success: the resolved row still carries the password
 * hash at that point, and handing it back is how it ends up somewhere it
 * shouldn't. Call `user()` for the session-safe copy.
 */
export type AttemptResult =
  | { ok: true }
  | { ok: false; reason: AttemptFailure };

/** Metadata about the current session, passed to `validateSession`. */
export interface SessionInfo {
  /** The user id stored in the session cookie (always a string). */
  uid: string;
  /** When the session was originally created via login. Preserved across `touch()` reseals. */
  issuedAt: Date;
  /** When the session expires. */
  expiresAt: Date;
}

/** Session lifetime and cookie settings. */
export interface SessionConfig {
  cookieName?: string;
  maxAge?: number;
  rememberMaxAge?: number;
  cookie?: Partial<ConfigurableCookieOptions>;
  /** Automatically extend session on read when past the halfway point. Default: false. */
  autoTouch?: boolean;
}

interface AuthConfigBase<TUser extends AnyUser> {
  secret: string;
  cookie: CookieBridge;
  /**
   * Optional server-side session revocation check, run once per request on the
   * first session read. Return `false` to treat the session as logged out.
   *
   * Enables "log out everywhere" — e.g. reject sessions issued before the
   * user's `passwordChangedAt`:
   *
   * ```ts
   * validateSession: async ({ uid, issuedAt }) => {
   *   const user = await db.user.find(uid);
   *   return !user?.passwordChangedAt || issuedAt >= user.passwordChangedAt;
   * }
   * ```
   *
   * Note: this adds a lookup on every request, which negates the zero-DB
   * benefit of `sessionFields` mode — use a fast store (memory/Redis) there.
   */
  validateSession?: (session: SessionInfo) => boolean | Promise<boolean>;

  // Laravel-style: provide hash + resolveUserByCredentials and attempt()
  // automatically strips "password", looks up the user, and verifies the hash.
  // resolveUserByCredentials can return any user shape — it only needs id + the passwordField.
  // It does NOT need to match TUser since it's only used internally for verification.
  hash?: HashInstance;
  resolveUserByCredentials?: (
    credentials: Record<string, any>,
  ) => Promise<AnyUser | null | undefined>;
  credentialKey?: string; // key in credentials holding the plaintext password (default: 'password')
  passwordField?: string; // field on user holding the hash (default: 'password')

  // Escape hatch: full control over lookup + verification.
  // If provided, takes precedence over the Laravel-style config above.
  attemptUser?: (credentials: Record<string, any>) => Promise<TUser | null | undefined>;
}

/**
 * Database-backed: `user()` calls `resolveUser(id)` on every request.
 *
 * `TUser` is the safe user type returned by `resolveUser` — this is what `user()` exposes.
 * It should NOT include sensitive fields like password.
 * `resolveUserByCredentials` can return any shape (it only needs id + password field for verification).
 */
export interface AuthConfigWithResolveUser<
  TUser extends AnyUser,
  TSession extends StoredSession = StoredSession,
  TExtra = Record<string, unknown>,
> extends AuthConfigBase<TUser> {
  resolveUser: (id: string) => Promise<TUser | null | undefined>;
  session?: SessionConfig & {
    /**
     * Keep sessions in your database instead of the cookie. The cookie then
     * identifies the session and every session read calls `find`.
     */
    store?: SessionStore<TSession, TExtra>;
  };
  /** Cannot use `sessionFields` together with `resolveUser`. */
  sessionFields?: never;
}

/**
 * Cookie-backed: `user()` reads declared fields from the session cookie.
 *
 * The `id` field is always stored. List only additional fields.
 * Keep the total small — session cookies have a ~4KB size limit.
 *
 * **Staleness:** Data is snapshotted at login time. If a user's role
 * or permissions change server-side, the cookie retains the old values
 * until the user re-logs in. For authorization-critical fields (role,
 * permissions, subscription tier), prefer `resolveUser` to get fresh
 * data on every request.
 *
 * **ID type:** `user()` always returns `id` as a `string` — see {@link SessionUser}.
 */
export interface AuthConfigWithSessionFields<
  TUser extends AnyUser,
  K extends keyof TUser & string = keyof TUser & string,
> extends AuthConfigBase<TUser> {
  /** Cannot use `resolveUser` together with `sessionFields`. */
  resolveUser?: never;
  sessionFields: K[];
  session?: SessionConfig & {
    /** Needs `resolveUser`: with a store, the cookie no longer carries user fields. */
    store?: never;
  };
}

export type AuthConfig<
  TUser extends AnyUser = AnyUser,
  TSession extends StoredSession = StoredSession,
  TExtra = Record<string, unknown>,
> =
  | AuthConfigWithResolveUser<TUser, TSession, TExtra>
  | AuthConfigWithSessionFields<TUser>;

export interface AuthFactoryOptions {
  /** Override autoTouch for this request. When true, check()/user()/id() auto-extend the session past the halfway point. */
  autoTouch?: boolean;
}

export interface HashConfig {
  rounds?: number;
}

export interface AuthInstance<
  TUser extends AnyUser = AnyUser,
  TSession extends StoredSession = StoredSession,
  TExtra = Record<string, unknown>,
> {
  login(user: TUser, options?: LoginOptions<TExtra>): Promise<void>;
  loginById(id: string, options?: LoginOptions<TExtra>): Promise<void>;
  attempt(credentials: Record<string, any>, options?: LoginOptions<TExtra>): Promise<boolean>;
  /**
   * Same work as `attempt()`, but returns why it failed instead of discarding
   * it — no second lookup, because the resolve already happened.
   *
   * The reason is a fact, not a message. See {@link AttemptFailure} before
   * putting any of it on a screen.
   */
  attemptWithReason(
    credentials: Record<string, any>,
    options?: LoginOptions<TExtra>,
  ): Promise<AttemptResult>;
  logout(): Promise<void>;
  check(): Promise<boolean>;
  user(): Promise<SessionUser<TUser> | null>;
  id(): Promise<string | null>;
  /** The current row from `session.store.find`, with your own columns. Throws without a `session.store`. */
  session(): Promise<TSession | null>;
  /**
   * True if the browser sent a genuine, unexpired session cookie. Never
   * queries a database or calls `validateSession`, so it stays true for a
   * session that was revoked. Use it for cheap redirects in middleware; use
   * `check()` or `user()` to protect data.
   */
  hasSessionCookie(): Promise<boolean>;
  /**
   * Record that the signed-in user just proved it's them: with a password,
   * passkey, 2FA code or email code. Use before sensitive actions such as
   * changing the email, disabling 2FA or a payout.
   *
   * The time is stored with the session (in the sealed cookie, or through
   * `session.store.update`), so it ends with the
   * session: logout clears it, and a new `login()` starts without it. Doesn't
   * extend the session. Throws if there is no valid session.
   */
  confirm(): Promise<void>;
  /**
   * True if the user called `confirm()` within `maxAgeMs` (default 15 minutes)
   * in this session. Pass a shorter window for riskier actions.
   */
  isConfirmed(maxAgeMs?: number): Promise<boolean>;
  /** Forget the confirmation, so the next sensitive action asks again. Keeps the session. */
  clearConfirmation(): Promise<void>;
  /** Renew the session's expiry. With a `session.store`, also calls `update`. When autoTouch is disabled (default), only reseals past the halfway point. Does nothing if no valid session exists or if already resealed on this request. */
  touch(): Promise<void>;
}

export interface HashInstance {
  make(password: string): Promise<string>;
  verify(password: string, hash: string): Promise<boolean>;
}

export interface TokenVerifierConfig {
  secret: string;
  expiryMs?: number;
  /**
   * Binds tokens to a purpose (e.g. `'password-reset'`, `'email-verification'`).
   * A token only verifies against a verifier configured with the same purpose —
   * prevents a token minted for one flow from being replayed in another when
   * both verifiers share a secret. Required: every verifier declares what its
   * tokens are for.
   */
  purpose: string;
}

export interface TokenVerifierInstance {
  createToken(userId: string): string;
  verifyToken(token: string): { userId: string; iatMs: number } | null;
}

export interface RateLimitStore {
  increment(
    key: string,
    windowMs: number,
  ): Promise<{ count: number; resetAt: Date }>;
  reset(key: string): Promise<void>;
}

export interface RateLimiterConfig {
  maxAttempts: number;
  windowMs: number;
  /**
   * Where attempts are counted. Defaults to memory, which is per process.
   * Required in v3: pass `new MemoryRateLimitStore()` to keep using memory.
   */
  store?: RateLimitStore;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAt: Date;
}

export interface TOTPConfig {
  digits?: number;
  period?: number;
  window?: number;
}

export interface TOTPInstance {
  generateSecret(): string;
  generateQrUri(options: { secret: string; issuer: string; account: string }): string;
  /**
   * Verifies a token with built-in replay protection.
   *
   * `lastUsedCounter` is the time-step counter of the last successfully
   * verified code (pass `null` when the user has never verified one) —
   * codes at or before it are rejected, so a code can never be accepted
   * twice. On success, persist the returned `counter` and pass it back on
   * the next verification.
   */
  verify(
    token: string,
    secret: string,
    lastUsedCounter: number | null,
  ): { valid: boolean; counter: number | null };
}

export interface RecoveryCodeResult {
  valid: boolean;
  remaining: string[];
}
