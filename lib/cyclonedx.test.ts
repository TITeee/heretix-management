import { describe, it, expect } from "vitest"
import { convertCycloneDXToInventory, type CycloneDXBom } from "./cyclonedx"

// Fixtures are trimmed from real scanner output (Trivy 0.74.0, Syft 1.51.0),
// keeping the structure the importer depends on: bom-ref vs purl, the
// intermediate lockfile/OS nodes, and each scanner's property names.

function pkg(inventory: ReturnType<typeof convertCycloneDXToInventory>, name: string) {
  const p = inventory.packages.find(p => p.name === name)
  if (!p) throw new Error(`package ${name} not found`)
  return p
}

describe("convertCycloneDXToInventory — Trivy", () => {
  // `trivy fs` on a pnpm project: root → lockfile node (no purl) → direct deps
  const trivyFs: CycloneDXBom = {
    metadata: {
      component: { "bom-ref": "root-uuid", type: "application", name: "/src/app" },
      tools: { components: [{ name: "trivy", version: "0.74.0" }] },
    },
    components: [
      { "bom-ref": "lock-uuid", type: "application", name: "pnpm-lock.yaml",
        properties: [{ name: "aquasecurity:trivy:Type", value: "pnpm" }] },
      { "bom-ref": "pkg:npm/%40auth/core@0.41.3", type: "library", name: "core", version: "0.41.3", purl: "pkg:npm/%40auth/core@0.41.3" },
      { "bom-ref": "pkg:npm/jose@6.0.0", type: "library", name: "jose", version: "6.0.0", purl: "pkg:npm/jose@6.0.0" },
      { "bom-ref": "pkg:npm/next@16.0.0", type: "library", name: "next", version: "16.0.0", purl: "pkg:npm/next@16.0.0" },
    ],
    dependencies: [
      { ref: "root-uuid", dependsOn: ["lock-uuid"] },
      { ref: "lock-uuid", dependsOn: ["pkg:npm/%40auth/core@0.41.3", "pkg:npm/next@16.0.0"] },
      { ref: "pkg:npm/%40auth/core@0.41.3", dependsOn: ["pkg:npm/jose@6.0.0"] },
    ],
  }

  it("walks through the lockfile node to find direct dependencies", () => {
    const inv = convertCycloneDXToInventory(trivyFs)
    expect(inv.packages).toHaveLength(3)
    expect(pkg(inv, "@auth/core")).toMatchObject({ direct: true, deps: ["pkg:npm/jose@6.0.0"] })
    expect(pkg(inv, "next").direct).toBe(true)
    expect(pkg(inv, "jose").direct).toBe(false)
    expect(inv.sbomTool).toBe("trivy 0.74.0")
  })

  it("leaves packages under a flat, edge-less node unclassified", () => {
    // Installed-package scans (node-pkg, python-pkg, ...) list everything under
    // one node with no dependency edges — no lockfile to say what was asked for.
    const inv = convertCycloneDXToInventory({
      ...trivyFs,
      dependencies: [
        { ref: "root-uuid", dependsOn: ["lock-uuid"] },
        { ref: "lock-uuid", dependsOn: ["pkg:npm/%40auth/core@0.41.3", "pkg:npm/jose@6.0.0", "pkg:npm/next@16.0.0"] },
      ],
    })
    expect(inv.packages.map(p => p.direct)).toEqual([null, null, null])
  })

  // `trivy image rockylinux:9`: root → operating-system node → OS packages
  const trivyRocky: CycloneDXBom = {
    metadata: {
      component: { "bom-ref": "pkg:oci/rockylinux@sha256:d7be", type: "container", name: "rockylinux:9" },
    },
    components: [
      { "bom-ref": "os-uuid", type: "operating-system", name: "rocky", version: "9.3" },
      {
        "bom-ref": "pkg:rpm/rocky/findutils@4.8.0-6.el9?arch=x86_64&distro=rocky-9.3&epoch=1",
        type: "library", name: "findutils", version: "1:4.8.0-6.el9",
        purl: "pkg:rpm/rocky/findutils@4.8.0-6.el9?arch=x86_64&distro=rocky-9.3&epoch=1",
        properties: [{ name: "aquasecurity:trivy:SrcName", value: "findutils" }],
      },
      {
        "bom-ref": "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1",
        type: "library", name: "openssl-libs", version: "1:3.0.7-24.el9",
        purl: "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1",
        properties: [{ name: "aquasecurity:trivy:SrcName", value: "openssl" }],
      },
    ],
    dependencies: [
      { ref: "pkg:oci/rockylinux@sha256:d7be", dependsOn: ["os-uuid"] },
      { ref: "os-uuid", dependsOn: ["pkg:rpm/rocky/findutils@4.8.0-6.el9?arch=x86_64&distro=rocky-9.3&epoch=1"] },
      {
        ref: "pkg:rpm/rocky/findutils@4.8.0-6.el9?arch=x86_64&distro=rocky-9.3&epoch=1",
        dependsOn: ["pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1"],
      },
    ],
  }

  it("maps the OS point release to the major-version ecosystem heretix-api matches on", () => {
    const inv = convertCycloneDXToInventory(trivyRocky)
    expect(inv.packages.map(p => p.ecosystem)).toEqual(["Rocky Linux:9", "Rocky Linux:9"])
    // epoch stays in the version, as heretix-cli reports it
    expect(pkg(inv, "findutils").version).toBe("1:4.8.0-6.el9")
    expect(pkg(inv, "findutils").deps).toEqual(["pkg:rpm/rocky/openssl-libs@1:3.0.7-24.el9"])
    expect(inv).toMatchObject({ hostname: "rockylinux:9", type: "docker_image", os: { id: "rocky", versionId: "9.3" } })
  })

  it("does not classify OS packages hanging off the operating-system node", () => {
    const inv = convertCycloneDXToInventory(trivyRocky)
    expect(inv.packages.map(p => p.direct)).toEqual([null, null])
  })

  it("reads the source package from Trivy's SrcName", () => {
    const inv = convertCycloneDXToInventory(trivyRocky)
    expect(pkg(inv, "openssl-libs").sourcePackage).toBe("openssl")
    expect(pkg(inv, "findutils").sourcePackage).toBe("findutils")
  })

  it("resolves Alpine packages, whose distro qualifier has no distro id", () => {
    const inv = convertCycloneDXToInventory({
      components: [{
        "bom-ref": "pkg:apk/alpine/musl@1.2.5-r1?arch=x86_64&distro=3.20.10", type: "library",
        name: "musl", version: "1.2.5-r1", purl: "pkg:apk/alpine/musl@1.2.5-r1?arch=x86_64&distro=3.20.10",
      }],
    })
    expect(pkg(inv, "musl").ecosystem).toBe("Alpine:v3.20")
  })
})

describe("convertCycloneDXToInventory — Syft", () => {
  it("truncates the os-release VERSION_ID and reads each cataloger's source-package property", () => {
    const inv = convertCycloneDXToInventory({
      metadata: { component: { "bom-ref": "093ac00b", type: "container", name: "app" } },
      components: [
        { "bom-ref": "os:alpine@3.24.1", type: "operating-system", name: "alpine", version: "3.24.1" },
        {
          "bom-ref": "pkg:apk/alpine/busybox-binsh@1.37.0-r20?arch=x86_64&distro=alpine-3.24.1&package-id=1e1a",
          type: "library", name: "busybox-binsh", version: "1.37.0-r20",
          purl: "pkg:apk/alpine/busybox-binsh@1.37.0-r20?arch=x86_64&distro=alpine-3.24.1&upstream=busybox",
          properties: [{ name: "syft:metadata:originPackage", value: "busybox" }],
        },
        {
          "bom-ref": "deb-1", type: "library", name: "libssl3", version: "3.0.15-1",
          purl: "pkg:deb/debian/libssl3@3.0.15-1?arch=amd64&distro=debian-12",
          properties: [{ name: "syft:metadata:source", value: "openssl" }],
        },
        {
          "bom-ref": "rpm-1", type: "library", name: "openssl-libs", version: "1:3.0.7-24.el9",
          purl: "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1",
          properties: [{ name: "syft:metadata:sourceRpm", value: "openssl-3.0.7-24.el9.src.rpm" }],
        },
      ],
    })
    expect(pkg(inv, "busybox-binsh")).toMatchObject({ ecosystem: "Alpine:v3.24", sourcePackage: "busybox", direct: null })
    expect(pkg(inv, "libssl3")).toMatchObject({ ecosystem: "Debian:12", sourcePackage: "openssl" })
    expect(pkg(inv, "openssl-libs")).toMatchObject({ ecosystem: "Rocky Linux:9", sourcePackage: "openssl" })
  })

  // Debian, Ubuntu and Alpine advisories give source versions, and a binary's version can differ
  // from its source's (dmsetup 2:1.02.205-2 is built from lvm2 2.03.31-2).
  it("reads the source version an SBOM gives for an OS package, and none for a language package", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        {
          "bom-ref": "dmsetup", type: "library", name: "dmsetup", version: "2:1.02.205-2",
          purl: "pkg:deb/debian/dmsetup@2:1.02.205-2?distro=debian-13",
          properties: [{ name: "heretix:source-package", value: "lvm2" }, { name: "heretix:source-version", value: "2.03.31-2" }],
        },
        {
          "bom-ref": "login", type: "library", name: "login", version: "1:4.16.0-2+really2.41-5",
          purl: "pkg:deb/debian/login@1:4.16.0-2+really2.41-5?distro=debian-13",
          properties: [{ name: "syft:metadata:source", value: "util-linux" }, { name: "syft:metadata:sourceVersion", value: "2.41-5" }],
        },
        {
          "bom-ref": "mount", type: "library", name: "mount", version: "2.41-5",
          purl: "pkg:deb/debian/mount@2.41-5?distro=debian-13",
          properties: [{ name: "heretix:source-package", value: "util-linux" }],
        },
        {
          "bom-ref": "lodash", type: "library", name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21",
          properties: [{ name: "heretix:source-version", value: "9.9.9" }],
        },
      ],
    })
    expect(pkg(inv, "dmsetup")).toMatchObject({ sourcePackage: "lvm2", sourceVersion: "2.03.31-2" })
    expect(pkg(inv, "login")).toMatchObject({ sourcePackage: "util-linux", sourceVersion: "2.41-5" })
    expect(pkg(inv, "mount")).toMatchObject({ sourcePackage: "util-linux", sourceVersion: null })
    expect(pkg(inv, "lodash").sourceVersion).toBeNull()
  })

  // Trivy splits a deb's source version into SrcEpoch, SrcVersion and SrcRelease (trimmed from
  // `trivy image nginx:1.29`, Trivy 0.76.2, and ubuntu:24.04).
  it("puts back the source version Trivy gives in parts for a deb, and leaves RPM and apk alone", () => {
    const trivy = (name: string, version: string, purl: string, props: Record<string, string>) => ({
      "bom-ref": purl, type: "library" as const, name, version, purl,
      properties: Object.entries(props).map(([k, value]) => ({ name: `aquasecurity:trivy:${k}`, value })),
    })
    const inv = convertCycloneDXToInventory({
      components: [
        // The binary's epoch is not the source's: util-linux 2.41-5 has none.
        trivy("bsdutils", "1:2.41-5", "pkg:deb/debian/bsdutils@1%3A2.41-5?distro=debian-13.7", { SrcName: "util-linux", SrcVersion: "2.41", SrcRelease: "5" }),
        // A binNMU: the binary is 3.11-4+b1, its source 3.11-4.
        trivy("grep", "3.11-4+b1", "pkg:deb/debian/grep@3.11-4%2Bb1?distro=debian-13.7", { SrcName: "grep", SrcVersion: "3.11", SrcRelease: "4" }),
        // The source has an epoch of its own, the same as the binary's: nothing to add.
        trivy("login", "1:4.13+dfsg1-4ubuntu3.2", "pkg:deb/ubuntu/login@1%3A4.13%2Bdfsg1-4ubuntu3.2?distro=ubuntu-24.04", { SrcEpoch: "1", SrcName: "shadow", SrcVersion: "4.13+dfsg1", SrcRelease: "4ubuntu3.2" }),
        // The same version as the binary's: nothing to add.
        trivy("libc6", "2.41-12+deb13u4", "pkg:deb/debian/libc6@2.41-12%2Bdeb13u4?distro=debian-13.7", { SrcName: "glibc", SrcVersion: "2.41", SrcRelease: "12+deb13u4" }),
        trivy("openssl-libs", "1:3.5.9-1.el9_9", "pkg:rpm/rocky/openssl-libs@3.5.9-1.el9_9?distro=rocky-9.9&epoch=1", { SrcEpoch: "1", SrcName: "openssl", SrcVersion: "3.5.9", SrcRelease: "1.el9_9" }),
        trivy("musl", "1.2.5-r12", "pkg:apk/alpine/musl@1.2.5-r12?distro=3.21.10", { SrcName: "musl", SrcVersion: "1.2.5-r12" }),
      ],
    })
    expect(pkg(inv, "bsdutils")).toMatchObject({ sourcePackage: "util-linux", sourceVersion: "2.41-5" })
    expect(pkg(inv, "grep")).toMatchObject({ sourcePackage: "grep", sourceVersion: "3.11-4" })
    expect(pkg(inv, "login")).toMatchObject({ sourcePackage: "shadow", sourceVersion: null })
    expect(pkg(inv, "libc6")).toMatchObject({ sourcePackage: "glibc", sourceVersion: null })
    expect(pkg(inv, "openssl-libs")).toMatchObject({ sourcePackage: "openssl", sourceVersion: null })
    expect(pkg(inv, "musl")).toMatchObject({ sourcePackage: "musl", sourceVersion: null })
  })

  it("drops RPM gpg-pubkey entries, which are imported signing keys rather than packages", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        { "bom-ref": "k1", type: "library", name: "gpg-pubkey", version: "b86b3716-61e69f29", purl: "pkg:rpm/almalinux/gpg-pubkey@b86b3716-61e69f29?distro=almalinux-9.8" },
        { "bom-ref": "k2", type: "library", name: "gpg-pubkey", version: "b86b3716-61e69f29", purl: "pkg:rpm/alma/gpg-pubkey@b86b3716-61e69f29?arch=None&distro=alma-9.8" },
        { "bom-ref": "p1", type: "library", name: "bash", version: "5.1.8-9.el9", purl: "pkg:rpm/almalinux/bash@5.1.8-9.el9?arch=x86_64&distro=almalinux-9.8" },
      ],
    })
    expect(inv.packages.map(p => p.name)).toEqual(["bash"])
  })

  it("falls back to the operating-system component when a purl has no distro qualifier", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        { "bom-ref": "os", type: "operating-system", name: "debian", version: "12" },
        { "bom-ref": "deb-1", type: "library", name: "bash", version: "5.2.15-2+b7", purl: "pkg:deb/debian/bash@5.2.15-2%2Bb7?arch=amd64" },
      ],
    })
    expect(pkg(inv, "bash").ecosystem).toBe("Debian:12")
  })
})

describe("convertCycloneDXToInventory — language packages the OS installed", () => {
  // Paths as Syft 1.52.0 records them on UBI 9 language images (ubi9, nodejs-20,
  // ruby-33, openjdk-21, go-toolset) and Debian bookworm.
  const lang = (name: string, version: string, purl: string, path: string) => ({
    "bom-ref": purl, type: "library", name, version, purl,
    properties: [{ name: "syft:location:0:path", value: path }],
  })
  const osManagedComponents = [
    { "bom-ref": "rpm-1", type: "library", name: "python3-urllib3", version: "1.26.5-8.el9_8", purl: "pkg:rpm/redhat/python3-urllib3@1.26.5-8.el9_8?arch=noarch&distro=rhel-9.8" },
    lang("urllib3", "1.26.5", "pkg:pypi/urllib3@1.26.5", "/usr/lib/python3.9/site-packages/urllib3-1.26.5-py3.9.egg-info/PKG-INFO"),
    lang("gpg", "1.15.1", "pkg:pypi/gpg@1.15.1", "/usr/lib64/python3.9/site-packages/gpg-1.15.1-py3.9.egg-info"),
    lang("tar", "6.2.1", "pkg:npm/tar@6.2.1", "/usr/lib/node_modules/npm/node_modules/tar/package.json"),
    lang("net-imap", "0.4.25", "pkg:gem/net-imap@0.4.25", "/usr/share/gems/specifications/net-imap-0.4.25.gemspec"),
    lang("guava", "33.3.0-jre", "pkg:maven/com.google.guava/guava@33.3.0-jre", "/usr/share/java/guava/guava.jar"),
    lang("jansi", "2.4.1", "pkg:maven/org.fusesource.jansi/jansi@2.4.1", "/usr/lib/java/jansi/jansi.jar"),
  ]

  it("excludes language packages under the distro's own install paths, keeping them in the inventory", () => {
    const inv = convertCycloneDXToInventory({
      components: [{ "bom-ref": "os", type: "operating-system", name: "rhel", version: "9.8" }, ...osManagedComponents],
    })
    for (const name of ["urllib3", "gpg", "tar", "net-imap", "com.google.guava:guava", "org.fusesource.jansi:jansi"]) {
      expect(pkg(inv, name)).toMatchObject({ scope: "excluded", category: "os-managed" })
    }
    // The rpm that actually installed urllib3 is still what gets scanned.
    expect(pkg(inv, "python3-urllib3")).toMatchObject({ scope: null, category: null })
  })

  it("covers Debian's dist-packages", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        { "bom-ref": "os", type: "operating-system", name: "debian", version: "12" },
        lang("mercurial", "6.3.2", "pkg:pypi/mercurial@6.3.2", "/usr/lib/python3/dist-packages/mercurial-6.3.2.egg-info"),
      ],
    })
    expect(pkg(inv, "mercurial")).toMatchObject({ scope: "excluded", category: "os-managed" })
  })

  it("keeps packages installed by pip/npm/gem themselves, which go to /usr/local", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        { "bom-ref": "os", type: "operating-system", name: "rhel", version: "9.8" },
        lang("requests", "2.31.0", "pkg:pypi/requests@2.31.0", "/usr/local/lib/python3.9/site-packages/requests-2.31.0.dist-info/METADATA"),
        lang("pm2", "5.4.0", "pkg:npm/pm2@5.4.0", "/usr/local/lib/node_modules/pm2/package.json"),
        lang("rails", "7.2.0", "pkg:gem/rails@7.2.0", "/usr/local/share/gems/specifications/rails-7.2.0.gemspec"),
        lang("next", "16.0.0", "pkg:npm/next@16.0.0", "/app/node_modules/next/package.json"),
      ],
    })
    for (const name of ["requests", "pm2", "rails", "next"]) {
      expect(pkg(inv, name)).toMatchObject({ scope: null, category: null })
    }
  })

  it("leaves Go binaries alone, since /usr/bin also holds an image's own binaries", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        { "bom-ref": "os", type: "operating-system", name: "rhel", version: "9.8" },
        lang("stdlib", "go1.26.1", "pkg:golang/stdlib@go1.26.1", "/usr/bin/dlv"),
      ],
    })
    expect(pkg(inv, "stdlib")).toMatchObject({ scope: null, category: null })
  })

  it("does nothing on Alpine, where pip and npm install into /usr/lib too", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        { "bom-ref": "os", type: "operating-system", name: "alpine", version: "3.20.3" },
        lang("urllib3", "1.26.5", "pkg:pypi/urllib3@1.26.5", "/usr/lib/python3.12/site-packages/urllib3-1.26.5.dist-info/METADATA"),
      ],
    })
    expect(pkg(inv, "urllib3")).toMatchObject({ scope: null, category: null })
  })
})

describe("convertCycloneDXToInventory — kernel and build packages of another scanner's image", () => {
  // Trimmed from `trivy image php:8.4-cli` (CycloneDX): Debian packages with Trivy's SrcName.
  const deb = (name: string, version: string, src: string) => ({
    "bom-ref": `pkg:deb/debian/${name}@${version}?distro=debian-13`, type: "library" as const, name, version,
    purl: `pkg:deb/debian/${name}@${version}?distro=debian-13`,
    properties: [{ name: "aquasecurity:trivy:SrcName", value: src }],
  })
  const bom = (type: "container" | "operating-system" | "file", tool: string): CycloneDXBom => ({
    metadata: { component: { "bom-ref": "root", type, name: "php:8.4-cli" }, tools: { components: [{ name: tool, version: "0.76.2" }] } },
    components: [
      { "bom-ref": "os", type: "operating-system", name: "debian", version: "13" },
      deb("linux-libc-dev", "6.12.57-1", "linux"),
      deb("libbinutils", "2.44-3", "binutils"),
      deb("libc6-dev", "2.41-12", "glibc"),
      deb("libc6", "2.41-12", "glibc"),
      deb("libstdc++6", "14.2.0-19", "gcc-14"),
      deb("gcc-14", "14.2.0-19", "gcc-14"),
      { "bom-ref": "pkg:npm/lodash@4.17.21", type: "library", name: "lodash-dev", version: "4.17.21", purl: "pkg:npm/lodash-dev@4.17.21" },
    ],
  })

  it("tags them as heretix-cli does and leaves them out of the scan", () => {
    const inv = convertCycloneDXToInventory(bom("container", "trivy"))
    expect(pkg(inv, "linux-libc-dev")).toMatchObject({ category: "kernel", scope: "excluded" })
    expect(pkg(inv, "libbinutils")).toMatchObject({ category: "build", scope: "excluded" })
    expect(pkg(inv, "libc6-dev")).toMatchObject({ category: "build", scope: "excluded" })
    // A runtime library is kept, though its source also builds a -dev package.
    expect(pkg(inv, "libc6")).toMatchObject({ category: null, scope: null })
    expect(pkg(inv, "libstdc++6")).toMatchObject({ category: null, scope: null })
    // A compiler is told apart only by dpkg's Section, which other scanners do not record: kept.
    expect(pkg(inv, "gcc-14")).toMatchObject({ category: null, scope: null })
    // Only OS packages.
    expect(pkg(inv, "lodash-dev")).toMatchObject({ category: null, scope: null })
  })

  it("leaves a host or directory SBOM alone, where such packages may run", () => {
    for (const type of ["operating-system", "file"] as const) {
      const inv = convertCycloneDXToInventory(bom(type, "trivy"))
      expect(pkg(inv, "linux-libc-dev"), type).toMatchObject({ category: null, scope: null })
    }
  })

  it("leaves heretix-cli's own SBOM to its own tags", () => {
    const inv = convertCycloneDXToInventory(bom("container", "heretix-cli"))
    expect(pkg(inv, "libc6-dev")).toMatchObject({ category: null, scope: null })
  })
})

describe("convertCycloneDXToInventory — licenses", () => {
  it("keeps each licenses[] entry as written, whichever field it is in", () => {
    const inv = convertCycloneDXToInventory({
      components: [
        // heretix-cli: SPDX id, SPDX expression, and rpm free text in license.name
        { type: "library", name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21", licenses: [{ license: { id: "MIT" } }] },
        { type: "library", name: "cryptography", version: "42.0.0", purl: "pkg:pypi/cryptography@42.0.0", licenses: [{ expression: "Apache-2.0 OR BSD-3-Clause" }] },
        { type: "library", name: "bash", version: "5.1.8-9.el9", purl: "pkg:rpm/rocky/bash@5.1.8-9.el9?distro=rocky-9", licenses: [{ license: { name: "GPLv3+" } }] },
        // Several entries stay separate; duplicates and blanks are dropped.
        { type: "library", name: "multi", version: "1.0.0", purl: "pkg:npm/multi@1.0.0", licenses: [{ license: { id: "MIT" } }, { license: { name: " ISC " } }, { license: { id: "MIT" } }, { license: {} }] },
        { type: "library", name: "none", version: "1.0.0", purl: "pkg:npm/none@1.0.0" },
      ],
    })
    expect(pkg(inv, "lodash").licenses).toEqual(["MIT"])
    expect(pkg(inv, "cryptography").licenses).toEqual(["Apache-2.0 OR BSD-3-Clause"])
    expect(pkg(inv, "bash").licenses).toEqual(["GPLv3+"])
    expect(pkg(inv, "multi").licenses).toEqual(["MIT", "ISC"])
    expect(pkg(inv, "none").licenses).toEqual([])
  })
})

describe("convertCycloneDXToInventory — heretix-cli Windows Server", () => {
  // Trimmed from heretix-cli's own output on a Windows Server 2022 host.
  const bom: CycloneDXBom = {
    metadata: {
      component: {
        "bom-ref": "heretix:target:win-host", type: "operating-system", name: "win-host", version: "Microsoft Windows 10.0.20348.5761",
      },
    },
    components: [
      {
        "bom-ref": "pkg:generic/microsoft/Windows%20Server%202022%20%28Server%20Core%20installation%29@10.0.20348.5761",
        type: "library",
        name: "Windows Server 2022 (Server Core installation)",
        version: "10.0.20348.5761",
        purl: "pkg:generic/microsoft/Windows%20Server%202022%20%28Server%20Core%20installation%29@10.0.20348.5761",
        properties: [
          { name: "heretix:ecosystem", value: "advisory" },
          { name: "heretix:source", value: "windows-registry" },
          { name: "heretix:windows-features", value: "DHCPServer,NetFx4" },
        ],
      },
      { "bom-ref": "heretix:os:windows@10.0.20348.5761", type: "operating-system", name: "windows", version: "10.0.20348.5761" },
      { type: "library", name: "lodash", version: "4.17.21", purl: "pkg:npm/lodash@4.17.21", properties: [{ name: "heretix:ecosystem", value: "npm" }] },
    ],
    dependencies: [{ ref: "pkg:generic/microsoft/Windows%20Server%202022%20%28Server%20Core%20installation%29@10.0.20348.5761", dependsOn: [] }],
  }

  it("stores the release under MSRC's product name and the advisory ecosystem, as a manually added product is", () => {
    const inv = convertCycloneDXToInventory(bom)
    expect(pkg(inv, "Windows Server 2022 (Server Core installation)")).toMatchObject({
      version: "10.0.20348.5761",
      ecosystem: "advisory",
    })
    // Not the purl's namespace-joined name, which no advisory matches.
    expect(inv.packages.some(p => p.name.startsWith("microsoft/"))).toBe(false)
  })

  it("stores a runtime found outside any package manager under its catalog name and the product ecosystem", () => {
    const inv = convertCycloneDXToInventory({
      components: [{
        type: "application", name: "Node.js", version: "20.11.1", purl: "pkg:generic/nodejs/node@20.11.1",
        properties: [{ name: "heretix:ecosystem", value: "product" }, { name: "heretix:source", value: "source-install" }],
      }],
    })
    expect(pkg(inv, "Node.js")).toMatchObject({ version: "20.11.1", ecosystem: "product" })
  })

  it("keeps the server's installed optional features on its OS package, and none elsewhere", () => {
    const inv = convertCycloneDXToInventory(bom)
    expect(pkg(inv, "Windows Server 2022 (Server Core installation)").windowsFeatures).toEqual(["DHCPServer", "NetFx4"])
    expect(pkg(inv, "lodash").windowsFeatures).toEqual([])
  })

  it("leaves other packages to their purl, and the operating-system descriptor out", () => {
    const inv = convertCycloneDXToInventory(bom)
    expect(pkg(inv, "lodash").ecosystem).toBe("npm")
    expect(inv.packages.map(p => p.name).sort()).toEqual(["Windows Server 2022 (Server Core installation)", "lodash"])
  })
})

describe("runtime facts from heretix-cli (in-use, used-by, needs-restart)", () => {
  const bom: CycloneDXBom = {
    metadata: { component: { "bom-ref": "heretix:target:web-1", type: "operating-system", name: "web-1", version: "Debian GNU/Linux 13 (trixie)" } },
    components: [
      { "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1?distro=debian-13", type: "library", name: "libssl3t64", version: "3.5.1-1", purl: "pkg:deb/debian/libssl3t64@3.5.1-1?distro=debian-13",
        properties: [
          { name: "heretix:ecosystem", value: "Debian:13" }, { name: "heretix:source", value: "dpkg" },
          { name: "heretix:in-use", value: "true" }, { name: "heretix:used-by", value: "nginx.service,ssh.service" }, { name: "heretix:needs-restart", value: "true" },
          { name: "heretix:restart-needed-by", value: "ssh.service" },
        ] },
      { "bom-ref": "pkg:deb/debian/libexpat1@2.7.1-2?distro=debian-13", type: "library", name: "libexpat1", version: "2.7.1-2", purl: "pkg:deb/debian/libexpat1@2.7.1-2?distro=debian-13",
        properties: [{ name: "heretix:ecosystem", value: "Debian:13" }, { name: "heretix:source", value: "dpkg" }, { name: "heretix:in-use", value: "false" }] },
      // No code of its own: heretix-cli writes no in-use at all.
      { "bom-ref": "pkg:deb/debian/tzdata@2025b-4?distro=debian-13", type: "library", name: "tzdata", version: "2025b-4", purl: "pkg:deb/debian/tzdata@2025b-4?distro=debian-13",
        properties: [{ name: "heretix:ecosystem", value: "Debian:13" }, { name: "heretix:source", value: "dpkg" }] },
    ],
  }

  it("reads the three facts, and leaves a package without them undetermined rather than not in use", () => {
    const inv = convertCycloneDXToInventory(bom)
    expect(pkg(inv, "libssl3t64")).toMatchObject({ inUse: true, usedBy: ["nginx.service", "ssh.service"], needsRestart: true, restartNeededBy: ["ssh.service"] })
    expect(pkg(inv, "libexpat1")).toMatchObject({ inUse: false, usedBy: [], needsRestart: false, restartNeededBy: [] })
    expect(pkg(inv, "tzdata")).toMatchObject({ inUse: null, usedBy: [], needsRestart: false })
  })
})

describe("convertCycloneDXToInventory — when the packages were collected", () => {
  const convert = (timestamp?: unknown) => convertCycloneDXToInventory({ bomFormat: "CycloneDX", metadata: { component: { name: "h", type: "application" }, timestamp }, components: [] } as CycloneDXBom)

  it("is the SBOM's timestamp, in UTC", () => {
    for (const [timestamp, want] of [["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000Z"], ["2026-01-01T09:00:00+09:00", "2026-01-01T00:00:00.000Z"], ["2026-01-01", "2026-01-01T00:00:00.000Z"]]) {
      expect(convert(timestamp)).toMatchObject({ collectedAt: want, scannedAt: want })
    }
  })

  // The import goes on with its own time as scannedAt; the database refused some of these, which failed it.
  it.each([undefined, null, "", "not a date", 5, {}, [], "2026-13-45T00:00:00Z", "0000-01-01T00:00:00Z", "+275000-01-01T00:00:00Z"])("is not known from %j", (timestamp) => {
    const before = Date.now()
    const { collectedAt, scannedAt } = convert(timestamp)
    expect(collectedAt).toBeNull()
    expect(new Date(scannedAt).getTime()).toBeGreaterThanOrEqual(before)
  })
})
