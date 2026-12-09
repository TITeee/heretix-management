import { describe, it, expect } from "vitest"
import { classifyNonRuntime } from "./non-runtime"

describe("classifyNonRuntime", () => {
  it("tags the kernel and its headers", () => {
    expect(classifyNonRuntime("linux-image-6.12.0-amd64", "linux")).toBe("kernel")
    expect(classifyNonRuntime("linux-image-6.12.0-amd64-unsigned", "linux-signed-amd64")).toBe("kernel")
    expect(classifyNonRuntime("kernel-core", "kernel")).toBe("kernel")
    expect(classifyNonRuntime("linux-headers", "linux-headers")).toBe("kernel")
    expect(classifyNonRuntime("kernel-devel-5.14.0", null)).toBe("kernel")
  })

  it("tags build tooling by source and by -dev/-devel/-static/-headers name", () => {
    expect(classifyNonRuntime("libsframe1", "binutils")).toBe("build")
    expect(classifyNonRuntime("make", null)).toBe("build")
    expect(classifyNonRuntime("openssl-devel", "openssl")).toBe("build")
    expect(classifyNonRuntime("libssl-dev", "openssl")).toBe("build")
    expect(classifyNonRuntime("glibc-static", "glibc")).toBe("build")
  })

  it("keeps runtime libraries, including those of gcc and libtool", () => {
    expect(classifyNonRuntime("libgcc-s1", "gcc-14")).toBeNull()
    expect(classifyNonRuntime("libltdl7", "libtool")).toBeNull()
    expect(classifyNonRuntime("openssl", "openssl")).toBeNull()
  })
})
