/**
 * The copyright notices an advisory record asks to be shown with it.
 *
 * Wordfence Intelligence records (heretix-api's advisory-wordfence source, WordPress core,
 * plugins and themes) carry a `copyrights` object: Defiant's notice and license, and MITRE's for
 * a record with a CVE. Their license allows showing the record provided that the notices, the
 * license and a link to the record go with it, so the Advisory tab shows them under the record
 * (the link is the advisory's Reference). heretix-api keeps the record whole as rawData.
 *
 *   copyrights: {
 *     message: "This record contains material that is subject to copyright",
 *     defiant: { notice, license, license_url },
 *     mitre:   { notice, license, license_url },
 *   }
 */
export type CopyrightNotice = { notice: string; license: string | null; licenseUrl: string | null }

const str = (v: unknown): string | null => (typeof v === "string" && v.trim() !== "" ? v.trim() : null)

/** An http(s) URL, or null: the value comes from a third-party feed and becomes a link. */
function httpUrl(v: unknown): string | null {
  const s = str(v)
  if (!s) return null
  try {
    const u = new URL(s)
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : null
  } catch {
    return null
  }
}

/** The record's notices, in the order it lists them; none when it has none. */
export function copyrightNoticesOf(rawData: Record<string, unknown> | null | undefined): CopyrightNotice[] {
  const c = rawData?.copyrights
  if (!c || typeof c !== "object" || Array.isArray(c)) return []
  const out: CopyrightNotice[] = []
  for (const [key, value] of Object.entries(c as Record<string, unknown>)) {
    if (key === "message" || !value || typeof value !== "object") continue
    const v = value as Record<string, unknown>
    const notice = str(v.notice)
    if (!notice) continue
    out.push({ notice, license: str(v.license), licenseUrl: httpUrl(v.license_url) })
  }
  return out
}

/** The record's own sentence about the notices ("This record contains material ..."), if any. */
export function copyrightMessageOf(rawData: Record<string, unknown> | null | undefined): string | null {
  const c = rawData?.copyrights
  return c && typeof c === "object" && !Array.isArray(c) ? str((c as Record<string, unknown>).message) : null
}
