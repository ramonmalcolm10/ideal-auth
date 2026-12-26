// Auth
export { createAuth } from './auth.js';

// Hash
export { createHash, prehash } from './hash/index.js';

// Crypto utilities
export { generateToken } from './crypto/token.js';
export { signData, verifySignature } from './crypto/hmac.js';
export { encrypt, decrypt } from './crypto/encryption.js';
export { timingSafeEqual } from './crypto/timing-safe.js';

// Token verification (password reset, email verification, etc.)
export { createTokenVerifier } from './token-verifier/index.js';

// Rate limiting
export { createRateLimiter } from './rate-limit/index.js';
export { MemoryRateLimitStore } from './rate-limit/memory-store.js';

// TOTP (Two-Factor Authentication)
export { createTOTP } from './totp/index.js';
export { generateRecoveryCodes, verifyRecoveryCode } from './totp/recovery.js';

// Types
export type {
  AnyUser,
  AttemptFailure,
  AttemptResult,
  SessionUser,
  SessionInfo,
  CookieBridge,
  ConfigurableCookieOptions,
  CookieOptions,
  SessionPayload,
  SessionConfig,
  SessionStore,
  StoredSession,
  NewSession,
  SessionChanges,
  AuthConfig,
  AuthConfigWithResolveUser,
  AuthConfigWithSessionFields,
  HashConfig,
  LoginOptions,
  AuthInstance,
  AuthFactoryOptions,
  HashInstance,
  TokenVerifierConfig,
  TokenVerifierInstance,
  RateLimitStore,
  RateLimiterConfig,
  RateLimitResult,
  TOTPConfig,
  TOTPInstance,
  RecoveryCodeResult,
} from './types.js';
