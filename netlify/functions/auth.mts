import { randomBytes } from 'node:crypto'
import type { Config, Context } from '@netlify/functions'
import {
  ADMIN_DISCORD_ID,
  SESSION_COOKIE,
  SESSION_SECONDS,
  createSession,
  readSession,
  safeEqual,
} from '../lib/session.mts'

const STATE_COOKIE = 'oauth_state'
const STATE_SECONDS = 10 * 60

function cookie(url: URL, name: string, value: string, maxAge: number): string {
  const secure = url.hostname === 'localhost' ? '' : '; Secure'
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure}`
}

function redirect(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ Location: location, 'Cache-Control': 'no-store' })
  for (const value of cookies) headers.append('Set-Cookie', value)
  return new Response(null, { status: 302, headers })
}

function login(url: URL): Response {
  const clientId = process.env.DISCORD_CLIENT_ID
  if (!clientId || !process.env.DISCORD_CLIENT_SECRET) return redirect('/?error=setup')

  const state = randomBytes(16).toString('hex')
  const authorize = new URL('https://discord.com/oauth2/authorize')
  authorize.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: `${url.origin}/api/auth/callback`,
    response_type: 'code',
    scope: 'identify',
    state,
  }).toString()
  return redirect(authorize.toString(), [cookie(url, STATE_COOKIE, state, STATE_SECONDS)])
}

async function callback(url: URL, context: Context): Promise<Response> {
  const clearState = cookie(url, STATE_COOKIE, '', 0)
  const fail = (reason: string) => redirect(`/?error=${reason}`, [clearState])

  const clientId = process.env.DISCORD_CLIENT_ID
  const clientSecret = process.env.DISCORD_CLIENT_SECRET
  if (!clientId || !clientSecret) return fail('setup')

  if (url.searchParams.get('error') === 'access_denied') return fail('cancelled')

  const code = url.searchParams.get('code')
  const state = url.searchParams.get('state')
  const expectedState = context.cookies.get(STATE_COOKIE)
  if (!code || !state || !expectedState || !safeEqual(state, expectedState)) return fail('expired')

  try {
    const tokenResponse = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        grant_type: 'authorization_code',
        code,
        redirect_uri: `${url.origin}/api/auth/callback`,
      }),
    })
    if (!tokenResponse.ok) {
      console.error(`Discord token exchange failed with status ${tokenResponse.status}`)
      return fail('failed')
    }
    const { access_token: accessToken } = await tokenResponse.json()

    const userResponse = await fetch('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${accessToken}` },
    })
    if (!userResponse.ok) {
      console.error(`Discord user lookup failed with status ${userResponse.status}`)
      return fail('failed')
    }
    const user = await userResponse.json()
    if (user.id !== ADMIN_DISCORD_ID) return fail('denied')

    const session = createSession({ id: user.id, username: user.username }, clientSecret)
    return redirect('/', [clearState, cookie(url, SESSION_COOKIE, session, SESSION_SECONDS)])
  } catch (error) {
    console.error('Discord login failed:', error instanceof Error ? error.message : 'unknown error')
    return fail('failed')
  }
}

export default async (req: Request, context: Context): Promise<Response> => {
  const url = new URL(req.url)
  const route = `${req.method} ${context.params.action}`

  switch (route) {
    case 'GET login':
      return login(url)
    case 'GET callback':
      return callback(url, context)
    case 'GET verify': {
      const user = readSession(context.cookies.get(SESSION_COOKIE))
      return Response.json({ user }, { headers: { 'Cache-Control': 'no-store' } })
    }
    case 'POST logout':
      return new Response(null, {
        status: 204,
        headers: { 'Set-Cookie': cookie(url, SESSION_COOKIE, '', 0) },
      })
    default:
      return Response.json({ error: 'Not found' }, { status: 404 })
  }
}

export const config: Config = {
  path: '/api/auth/:action',
}
