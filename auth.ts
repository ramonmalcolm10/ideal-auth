import type {
  AnyUser,
  AuthInstance,
  AuthConfig,
  AuthFactoryOptions,
  SessionStore,
  StoredSession,
} from './types.js';
import { createAuthInstance } from './auth-instance.js';

const SESSION_DEFAULTS = {
  cookieName: 'ideal_session',
  maxAge: 60 * 60 * 24 * 7, // 7 days
  rememberMaxAge: 60 * 60 * 24 * 30, // 30 days
};

/**
 * Create an auth factory.
 *
 * `TUser` is the session user type — what `user()` returns.
 * Do not include sensitive fields like password in this type.
 *
 * @example
 * type SessionUser = { id: string; email: string; name: string };
 * createAuth<SessionUser>({ ... })
 */
export function createAuth<
  TUser extends AnyUser,
  TSession extends StoredSession = StoredSession,
  TExtra = Record<string, unknown>,
>(
  config: AuthConfig<TUser, TSession, TExtra>,
): (options?: AuthFactoryOptions) => AuthInstance<TUser, TSession, TExtra> {
  // Structural validations — code-level config, always known at definition time
  if (config.resolveUser && config.sessionFields) {
    throw new Error('Provide either resolveUser or sessionFields, not both');
  }

  if (!config.resolveUser && !config.sessionFields) {
    throw new Error('Provide either resolveUser or sessionFields');
  }

  if (config.sessionFields && config.sessionFields.filter((f) => f !== 'id').length === 0) {
    throw new Error('sessionFields must contain at least one field besides id');
  }

  // Widened: the types forbid this pairing, but plain JS callers can write it.
  const sessionStore = config.sessionStore as SessionStore<TSession, TExtra> | undefined;
  if (sessionStore) {
    if (config.sessionFields) {
      throw new Error('sessionStore requires resolveUser — it cannot be used with sessionFields');
    }
    const missing = (['create', 'find', 'update', 'delete'] as const).filter(
      (name) => typeof sessionStore[name] !== 'function',
    );
    if (missing.length > 0) {
      throw new Error(`sessionStore is missing: ${missing.join(', ')}`);
    }
  }

  const configAutoTouch = config.session?.autoTouch ?? false;

  return (options?: AuthFactoryOptions) =>
    createAuthInstance<TUser, TSession, TExtra>({
      secret: config.secret,
      cookie: config.cookie,
      cookieName: config.session?.cookieName ?? SESSION_DEFAULTS.cookieName,
      maxAge: config.session?.maxAge ?? SESSION_DEFAULTS.maxAge,
      rememberMaxAge: config.session?.rememberMaxAge ?? SESSION_DEFAULTS.rememberMaxAge,
      cookieOptions: config.session?.cookie ?? {},
      autoTouch: options?.autoTouch ?? configAutoTouch,
      validateSession: config.validateSession,
      sessionStore,
      resolveUser: config.resolveUser,
      sessionFields: config.sessionFields,
      hash: config.hash,
      resolveUserByCredentials: config.resolveUserByCredentials,
      credentialKey: config.credentialKey ?? 'password',
      passwordField: config.passwordField ?? 'password',
      attemptUser: config.attemptUser,
    });
}
