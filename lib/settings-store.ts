import { prisma } from "@/lib/db"
import { envHeretixApiUrl, getHeretixApiKey, getHeretixApiUrl } from "@/lib/heretix-api"
import { isMaskedSecret } from "@/lib/settings-keys"

/**
 * The value the Settings page means for a secret: what it typed, or, when it
 * sent back the mask it was given (the field left as it was), the stored one.
 */
export async function secretOrStored(key: string, sent: unknown): Promise<string | undefined> {
  if (!isMaskedSecret(sent)) return typeof sent === "string" ? sent : undefined
  const row = await prisma.setting.findUnique({ where: { key } })
  return row?.value
}

export const API_KEY_NEEDED = "The URL points to another server: enter the API key again. The saved key is only sent to the server it was saved for."

const originOf = (url: string): string | null => (URL.canParse(url) ? new URL(url).origin : null)
const sameServer = (a: string, b: string): boolean => originOf(a) !== null && originOf(a) === originOf(b)

/**
 * Whether the saved key would go to a server (scheme, host and port) it was not given for, if
 * heretix-api's URL and key were set to `url` and `key` (undefined: left as it is; empty: the
 * environment's). It is shown to nobody, and pointing the URL at a server of one's own would
 * read it out. The key from Settings belongs to the server in use, the environment's to the one
 * in the environment too. A key typed now goes where its owner says.
 */
export async function savedKeyWouldMove({ url, key }: { url?: string; key?: string }): Promise<boolean> {
  if (key) return false
  const [current, row] = await Promise.all([
    getHeretixApiUrl(),
    prisma.setting.findUnique({ where: { key: "HERETIX_API_KEY" } }),
  ])
  const target = url === undefined ? current : url || envHeretixApiUrl()
  const usesStored = Boolean(row?.value)
  if (usesStored && key === undefined) return !sameServer(target, current)
  if (!process.env.HERETIX_API_KEY) return false
  return !sameServer(target, envHeretixApiUrl()) && (usesStored || !sameServer(target, current))
}

/** The key a connection test uses: the one typed, the saved one for its mask, else the environment's. */
export async function apiKeyToTest(sent: unknown): Promise<string | undefined> {
  if (isMaskedSecret(sent)) return (await getHeretixApiKey()) ?? undefined
  return (typeof sent === "string" && sent) || process.env.HERETIX_API_KEY || undefined
}
