import { describe, it, expect, vi, beforeEach } from "vitest"
import dns from "node:dns/promises"
import { assertPublicHttpUrl } from "./url-guard"

vi.mock("node:dns/promises", () => ({ default: { lookup: vi.fn() } }))
const lookup = vi.mocked(dns.lookup) as unknown as ReturnType<typeof vi.fn>
const resolvesTo = (...addresses: string[]) => lookup.mockResolvedValue(addresses.map((address) => ({ address, family: address.includes(":") ? 6 : 4 })))

describe("assertPublicHttpUrl", () => {
  beforeEach(() => { lookup.mockReset() })

  it("takes http and https to a name or an address, LAN and localhost included", async () => {
    resolvesTo("93.184.216.34")
    await expect(assertPublicHttpUrl("https://hooks.slack.com/services/x")).resolves.toBeUndefined()
    resolvesTo("10.0.0.5", "fd12::5")
    await expect(assertPublicHttpUrl("http://heretix-api.internal:5000")).resolves.toBeUndefined()
    // heretix-api often runs beside this app, so loopback and private addresses are allowed.
    await expect(assertPublicHttpUrl("http://127.0.0.1:5000")).resolves.toBeUndefined()
    await expect(assertPublicHttpUrl("http://192.168.1.10")).resolves.toBeUndefined()
  })

  it("refuses what is not an http(s) URL", async () => {
    await expect(assertPublicHttpUrl("not a url")).rejects.toThrow("Invalid URL")
    await expect(assertPublicHttpUrl("file:///etc/passwd")).rejects.toThrow("http or https")
    await expect(assertPublicHttpUrl("gopher://example.com")).rejects.toThrow("http or https")
  })

  it("refuses the cloud metadata service and link-local addresses, written as an address", async () => {
    for (const url of ["http://169.254.169.254/latest/meta-data/", "http://169.254.0.1"]) {
      await expect(assertPublicHttpUrl(url), url).rejects.toThrow("link-local/metadata address")
    }
    expect(lookup).not.toHaveBeenCalled()
  })

  it("refuses an IPv6 address written in the URL, as a name that does not resolve", async () => {
    // URL keeps the brackets in hostname ("[fe80::1]"), which is no IP to net.isIP and no name to
    // DNS: every IPv6 literal is refused, the metadata ones and a harmless [::1] alike.
    lookup.mockImplementation(async () => { throw new Error("ENOTFOUND") })
    const urls = ["http://[fe80::1]", "http://[fd00:ec2::254]", "http://[::ffff:169.254.169.254]", "http://[::1]:5000"]
    const results = await Promise.all(urls.map((url) => assertPublicHttpUrl(url).then(() => "allowed", (e: Error) => e.message)))
    expect(results).toEqual(urls.map(() => "Could not resolve hostname"))
  })

  it("refuses a name that resolves to one, even among other addresses", async () => {
    resolvesTo("93.184.216.34", "169.254.169.254")
    await expect(assertPublicHttpUrl("http://rebind.example")).rejects.toThrow("resolve to a link-local/metadata address")
    for (const address of ["fe80::1", "FE80::abcd", "fd00:ec2::254", "::ffff:169.254.169.254"]) {
      resolvesTo("2001:db8::1", address)
      await expect(assertPublicHttpUrl("http://v6.example"), address).rejects.toThrow("resolve to a link-local/metadata address")
    }
  })

  it("refuses a name that does not resolve, or resolves to nothing", async () => {
    lookup.mockImplementation(async () => { throw new Error("ENOTFOUND") })
    await expect(assertPublicHttpUrl("http://nowhere.invalid")).rejects.toThrow("Could not resolve hostname")
    resolvesTo()
    await expect(assertPublicHttpUrl("http://empty.example")).rejects.toThrow("resolve to a link-local/metadata address")
  })
})
