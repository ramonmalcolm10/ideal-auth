import { sealData, unsealData } from 'iron-session';
import type { SessionPayload } from '../types.js';

/**
 * Cookie contents when a `session.store` is configured: which session this is
 * and how long the cookie lasts. Everything about the user is in the store.
 */
export interface SessionPointer {
  sid: string;
  exp: number;
  ttl: number;
  ses?: true;
}

export async function sealPointer(
  { sid, exp, ttl, ses }: SessionPointer,
  secret: string,
): Promise<string> {
  const pointer: SessionPointer = { sid, exp, ttl, ...(ses && { ses }) };
  return sealData(pointer, { password: secret, ttl });
}

export async function unsealPointer(
  sealed: string,
  secret: string,
): Promise<SessionPointer | null> {
  try {
    const { sid, exp, ttl, ses } = await unsealData<SessionPointer>(sealed, { password: secret });
    if (typeof sid !== 'string' || !sid || !(ttl > 0)) return null;
    if (!(exp > Date.now() / 1000)) return null;
    return { sid, exp, ttl, ...(ses === true && { ses }) };
  } catch {
    return null;
  }
}

export async function seal(
  payload: SessionPayload,
  secret: string,
): Promise<string> {
  // Pass the session ttl explicitly — iron-session defaults its internal seal
  // expiry to 14 days, which would silently cap sessions with a longer maxAge
  // (e.g. the 30-day rememberMaxAge) regardless of the payload's own exp.
  return sealData(payload, { password: secret, ttl: payload.ttl });
}

export async function unseal(
  sealed: string,
  secret: string,
): Promise<SessionPayload | null> {
  try {
    const data = await unsealData<SessionPayload>(sealed, {
      password: secret,
    });

    if (!data || !data.uid || !data.iat || !data.exp) return null;
    if (data.exp < Math.floor(Date.now() / 1000)) return null;

    return {
      uid: data.uid,
      iat: data.iat,
      exp: data.exp,
      ttl: (typeof data.ttl === 'number' && data.ttl > 0) ? data.ttl : (data.exp - data.iat),
      ...(data.data !== undefined && { data: data.data }),
      ...(typeof data.cat === 'number' && { cat: data.cat }),
      ...(data.ses === true && { ses: true as const }),
    };
  } catch {
    return null;
  }
}
