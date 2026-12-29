import { describe, it, expect } from "vitest"
import { MCP_CALLS_PER_MINUTE, claimMcpCall } from "./limit"

describe("claimMcpCall", () => {
  it("lets a token make its calls, then names the wait until the minute is over", () => {
    for (let i = 0; i < MCP_CALLS_PER_MINUTE; i++) expect(claimMcpCall("a", 1_000)).toBeNull()
    expect(claimMcpCall("a", 31_000)).toBe(30)
    expect(claimMcpCall("a", 60_999)).toBe(1)
    expect(claimMcpCall("a", 61_000)).toBeNull()
  })

  it("counts each token apart", () => {
    for (let i = 0; i < MCP_CALLS_PER_MINUTE; i++) claimMcpCall("b", 1_000)
    expect(claimMcpCall("b", 1_000)).not.toBeNull()
    expect(claimMcpCall("c", 1_000)).toBeNull()
  })
})
