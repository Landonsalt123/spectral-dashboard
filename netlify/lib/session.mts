import { createHmac, timingSafeEqual } from 'node:crypto'

/** The only Discord account allowed into the dashboard. */
export const ADMIN_DISCORD_ID = '1328944101613113400'

export const SESSION_COOKIE = 'session'
export const SESSION_SECONDS = 30 * 24 * 60 * 60

export type SessionUser = { id: string; username: string }

function sign(payload: string, clientSecret: string): string {
  // Domain-separated so the signature can only ever be used as a session.
  const key = createHmac('sha256', clientSecret).update('dashboard-session-v1').digest()
  return createHmac('sha256', key).update(payload).digest('base64url')
}

export function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

export function createSession(user: SessionUser, clientSecret: string): string {
  const payload = Buffer.from(
    JSON.stringify({ ...user, expiresAt: Date.now() + SESSION_SECONDS * 1000 }),
  ).toString('base64url')
  return `${payload}.${sign(payload, clientSecret)}`
}

/** Returns the signed-in admin, or null. Call this in any endpoint that needs a login. */
export function readSession(token: string | undefined): SessionUser | null {
  const clientSecret = process.env.DISCORD_CLIENT_SECRET
  if (!token || !clientSecret) return null

  const [payload, signature, ...rest] = token.split('.')
  if (!payload || !signature || rest.length > 0) return null
  if (!safeEqual(signature, sign(payload, clientSecret))) return null

  const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  if (session.expiresAt <= Date.now() || session.id !== ADMIN_DISCORD_ID) return null
  return { id: session.id, username: session.username }
}
