import { parsePURL, type ParsedPURL } from "@/lib/purl"

type Component = { "bom-ref"?: unknown; purl?: unknown; version?: unknown; components?: unknown }

/** "urn:cdx:<serial>/<version>#<bom-ref>": an element of the document with that serial number. */
const BOM_LINK = /^urn:cdx:([^/#]+)\/[^#]*#(.+)$/

function decode(s: string): string {
  try { return decodeURIComponent(s) } catch { return s }
}

/**
 * The PURL's epoch put in front of the version, as rpm and dpkg write it and an alert stores it.
 * Trivy and Syft give it as a qualifier ("@3.0.7-24.el9?epoch=1").
 */
export function versionWithEpoch(version: string, purl: ParsedPURL): string {
  const epoch = purl.qualifiers["epoch"]
  if (!epoch || !/^[1-9]\d*$/.test(epoch) || /^\d+:/.test(version)) return version
  return `${epoch}:${version}`
}

function withEpoch(p: ParsedPURL): ParsedPURL {
  return p.version ? { ...p, version: versionWithEpoch(p.version, p) } : p
}

/**
 * What an `affects[].ref` of a CycloneDX VEX document names. A ref is a component's bom-ref, which
 * is a PURL in some tools' documents and an arbitrary id in others': the document's own components
 * are looked up first, then the ref itself is read as a PURL. Null when neither says which package
 * is meant (a component of another document under an id, or one without a PURL): a name alone is
 * not guessed at.
 */
export function vexRefResolver(bom: { serialNumber?: unknown; components?: unknown }): (ref: string) => ParsedPURL | null {
  const byRef = new Map<string, Component>()
  const pending: unknown[] = Array.isArray(bom.components) ? [...bom.components] : []
  while (pending.length > 0) {
    const c = pending.pop() as Component | null
    if (!c || typeof c !== "object") continue
    if (typeof c["bom-ref"] === "string") byRef.set(c["bom-ref"], c)
    if (Array.isArray(c.components)) for (const child of c.components) pending.push(child)
  }
  const serial = typeof bom.serialNumber === "string" ? bom.serialNumber.replace(/^urn:uuid:/i, "").toLowerCase() : null

  return (ref) => {
    if (typeof ref !== "string") return null
    const link = ref.match(BOM_LINK)
    const id = link ? decode(link[2]) : ref
    // The same id in another document is another component.
    const component = !link || link[1].toLowerCase() === serial ? byRef.get(id) : undefined
    if (component && typeof component.purl === "string") {
      const parsed = parsePURL(component.purl)
      if (parsed) {
        const version = parsed.version ?? (typeof component.version === "string" && component.version ? component.version : null)
        return withEpoch({ ...parsed, version })
      }
    }
    const parsed = parsePURL(id)
    return parsed && withEpoch(parsed)
  }
}
