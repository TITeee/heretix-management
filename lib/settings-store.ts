import { prisma } from "@/lib/db"
import { getHeretixApiUrl } from "@/lib/heretix-api"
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

/**
 * Whether `url` is on another server (scheme, host and port) than the heretix-api in use. The
 * saved key does not follow to one: it is shown to nobody, and pointing the URL at a server of
 * one's own would read it out.
 */
export async function changesHeretixApiHost(url: string): Promise<boolean> {
  try {
    return new URL(url).origin !== new URL(await getHeretixApiUrl()).origin
  } catch {
    return true
  }
}
