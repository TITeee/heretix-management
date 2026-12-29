import type { NextAuthConfig } from "next-auth"

// The routes that accept an API token (see lib/api-token.ts for the scopes).
// proxy.ts requires a session for everything else, so a bearer request to one
// of these is let through here and the route authenticates the token itself
// (lib/api-auth.ts) — an invalid token is still rejected there, with a 401.
const API_TOKEN_ROUTES = [/^\/api\/assets$/, /^\/api\/assets\/[^/]+\/scan$/, /^\/api\/remediation\/plan$/, /^\/api\/remediation\/runs$/, /^\/api\/mcp$/]

export function isApiTokenRequest(pathname: string, authorization: string | null): boolean {
  return !!authorization?.toLowerCase().startsWith("bearer ") && API_TOKEN_ROUTES.some(r => r.test(pathname))
}

/**
 * Whether a request without a session gets a 401 instead of the login page. A script that sends a
 * change follows the redirect to that page and reads its 200 as success. A link to an API route
 * (an export) that was clicked still leads to the login page.
 */
export function needsJsonAnswer(pathname: string, fetchMode: string | null): boolean {
  return pathname.startsWith("/api/") && fetchMode !== "navigate"
}

export const authConfig: NextAuthConfig = {
  providers: [],
  pages: { signIn: "/login" },
  trustHost: true,
  session: { strategy: "jwt" },
  callbacks: {
    authorized({ auth, request }) {
      const { nextUrl } = request
      const isLoggedIn = !!auth?.user
      const isAuthRoute =
        nextUrl.pathname.startsWith("/login") ||
        nextUrl.pathname.startsWith("/api/auth")
      if (isAuthRoute) return true
      if (isApiTokenRequest(nextUrl.pathname, request.headers.get("authorization"))) return true
      if (isLoggedIn) return true
      if (needsJsonAnswer(nextUrl.pathname, request.headers.get("sec-fetch-mode"))) {
        return Response.json({ error: "Your session has ended. Sign in again, then retry." }, { status: 401 })
      }
      return false // to the login page
    },
    jwt({ token, user }) {
      if (user) token.id = user.id
      return token
    },
    session({ session, token }) {
      if (session.user) session.user.id = token.id as string
      return session
    },
  },
}
