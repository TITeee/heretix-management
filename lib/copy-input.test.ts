import { afterEach, describe, expect, it, vi } from "vitest"
import { copyInput } from "./copy-input"

function setup({ writeText, execCommand }: { writeText?: () => Promise<void>; execCommand?: () => boolean }) {
  const exec = vi.fn(execCommand ?? (() => true))
  vi.stubGlobal("navigator", writeText ? { clipboard: { writeText: vi.fn(writeText) } } : {})
  vi.stubGlobal("document", { execCommand: exec })
  const input = { value: "hx_abc", focus: vi.fn(), select: vi.fn() }
  return { input: input as unknown as HTMLInputElement, select: input.select, exec }
}

describe("copyInput", () => {
  afterEach(() => { vi.unstubAllGlobals() })

  it("uses the clipboard where the browser has it", async () => {
    const { input, exec } = setup({ writeText: async () => {} })
    expect(await copyInput(input)).toBe(true)
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith("hx_abc")
    expect(exec).not.toHaveBeenCalled()
  })

  it("copies the selection over plain HTTP, where there is no clipboard", async () => {
    const { input, select, exec } = setup({})
    expect(await copyInput(input)).toBe(true)
    expect(select).toHaveBeenCalled()
    expect(exec).toHaveBeenCalledWith("copy")
  })

  it("copies the selection when the clipboard refuses", async () => {
    const { input, exec } = setup({ writeText: async () => { throw new Error("NotAllowedError") } })
    expect(await copyInput(input)).toBe(true)
    expect(exec).toHaveBeenCalledWith("copy")
  })

  it("says so when neither works, with the value left selected", async () => {
    const no = setup({ execCommand: () => false })
    expect(await copyInput(no.input)).toBe(false)
    expect(no.select).toHaveBeenCalled()
    const throws = setup({ execCommand: () => { throw new Error("unsupported") } })
    expect(await copyInput(throws.input)).toBe(false)
  })
})
