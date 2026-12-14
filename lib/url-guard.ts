import dns from "node:dns/promises"
import net from "node:net"

// Deliberately narrow: this only blocks the cloud "instance metadata" address
// range (169.254.0.0/16 — reachable without authentication from AWS/GCP/
// Azure/etc. instances, and the classic SSRF-to-stolen-credentials path) and
// its IPv6 equivalents. Ordinary private/LAN addresses and localhost are
// allowed on purpose: heretix-api commonly runs on the same host or the same
// private network as this app (this deployment's own HERETIX_API_URL is
// http://localhost:5000), so blocking RFC1918/loopback would break that
// normal setup without meaningfully reducing risk — those targets aren't
// unauthenticated credential-dispensers the way the metadata service is.
/** An IPv6 address as its eight 16-bit groups ("::" expanded, a trailing dotted IPv4 as two groups). */
function ipv6Groups(ip: string): number[] | null {
  let text = ip.toLowerCase().split("%")[0]
  const dotted = text.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/)
  if (dotted) {
    const [a, b, c, d] = dotted[2].split(".").map(Number)
    text = `${dotted[1]}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`
  }
  const halves = text.split("::")
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(":") : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : []
  const fill = 8 - head.length - tail.length
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill("0"), ...tail].map((g) => parseInt(g, 16))
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null
}

function isLinkLocalOrMetadataAddress(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number)
    return a === 169 && b === 254
  }
  if (net.isIPv6(ip)) {
    const g = ipv6Groups(ip)
    if (!g) return true // not readable as an address: refuse rather than guess
    if ((g[0] & 0xffc0) === 0xfe80) return true // fe80::/10, link-local
    if (g[0] === 0xfd00 && g[1] === 0x0ec2 && g.slice(2, 7).every((x) => x === 0) && g[7] === 0x254) return true // AWS's IPv6 metadata alias
    // IPv4-mapped (::ffff:a.b.c.d, however it is written): the IPv4 address inside decides.
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return g[6] >> 8 === 169 && (g[6] & 0xff) === 254
    return false
  }
  return false
}

export async function assertPublicHttpUrl(rawUrl: string): Promise<void> {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new Error("Invalid URL")
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("URL must use http or https")
  }
  // URL keeps the brackets of an IPv6 address ("[fe80::1]"), which net.isIP does not take.
  const hostname = parsed.hostname.replace(/^\[|\]$/g, "")
  if (net.isIP(hostname)) {
    if (isLinkLocalOrMetadataAddress(hostname)) {
      throw new Error("URL may not target a link-local/metadata address")
    }
    return
  }
  let addresses: string[]
  try {
    addresses = (await dns.lookup(hostname, { all: true })).map((r) => r.address)
  } catch {
    throw new Error("Could not resolve hostname")
  }
  if (addresses.length === 0 || addresses.some(isLinkLocalOrMetadataAddress)) {
    throw new Error("URL may not resolve to a link-local/metadata address")
  }
}
