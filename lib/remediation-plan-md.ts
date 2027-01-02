/**
 * A remediation plan (lib/remediation-plan.ts) as a Markdown procedure for people to read and
 * approve: what to change, the commands, what code checked, and what is left to them.
 *
 * Text from the data (summaries, workarounds, package names) is untrusted: inline it is escaped so
 * it cannot turn into markup or HTML, and a workaround goes into a fenced block, verbatim.
 */
import { REBUILD_ESTIMATE } from "@/lib/remediation"
import { osCommands, printable, shQuote } from "@/lib/remediation-plan-commands"
import { catalogUrl, isMicrosoftProduct, isWindowsServer, laterUpdateText } from "@/lib/microsoft-updates"
import { restartText, type Check, type DependencyItem, type NoFixItem, type OsUpdateItem, type PlanAlertLine, type PlanDocument, type PlanItem, type ProductItem, type RebuildItem, type WorkaroundGroup } from "@/lib/remediation-plan"

const LEVEL: Record<Check["level"], string> = { ok: "OK", warning: "Warning", attention: "Needs attention" }
const TIER: Record<PlanAlertLine["severity"], string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", na: "Unknown" }

/**
 * Inline text: no markup, no HTML, one line. Only what can start markup in the middle of a line
 * is escaped (emphasis, code, links, HTML, table cells), so the raw file stays readable.
 */
export function mdText(s: string): string {
  return s
    .replace(/\s+/g, " ")
    .trim()
    .replace(/[\\`*_[\]<>|]/g, (c) => `\\${c}`)
    // One tilde is a Debian version ("1~deb12u1"); two would strike text through.
    .replace(/~~/g, "~\\~")
}

/** A fenced block that the text cannot close: a fence longer than any run of backticks in it. */
export function mdFence(text: string, lang = ""): string {
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((r) => r.length))
  const fence = "`".repeat(Math.max(3, longest + 1))
  return `${fence}${lang}\n${text.replace(/\n+$/, "")}\n${fence}`
}

function checks(list: Check[]): string {
  return list.map((c) => `- **${LEVEL[c.level]}**: ${mdText(c.text)}`).join("\n")
}

/**
 * The rows of a group's findings table. A no-fix group on an RHEL host can hold tens of thousands,
 * which no one reads in a procedure: the most urgent ones are listed (KEV, severity, CVSS; the
 * alerts come in that order), and the rest are counted.
 */
export const FINDINGS_ROWS = 100

function findings(alerts: PlanAlertLine[]): string {
  const rest = alerts.length - FINDINGS_ROWS
  const rows = alerts.slice(0, FINDINGS_ROWS).map((a) => [
    mdText(a.externalId),
    mdText(`${a.package} ${a.version}`),
    a.fixedVersion ? mdText(a.fixedVersion) : "none yet",
    `${TIER[a.severity]}${a.cvssScore !== null ? ` ${a.cvssScore.toFixed(1)}` : ""}`,
    a.isKev ? "KEV" : "",
    a.summary ? mdText(a.summary.length > 140 ? `${a.summary.slice(0, 140)}...` : a.summary) : "",
  ].join(" | "))
  const table = ["| Finding | Package | Fixed in | Severity | KEV | Summary |", "|---|---|---|---|---|---|", ...rows.map((r) => `| ${r} |`)].join("\n")
  return rest > 0 ? `${table}\n\n${alerts.length} findings: the ${FINDINGS_ROWS} most urgent are listed, and ${rest} more are on the asset's Remediation tab.` : table
}

function upgrades(item: { upgradeTo: { package: string; from: string; version: string }[] }): string {
  return item.upgradeTo.map((u) => `- ${mdText(u.package)}: ${mdText(u.from)} to **${mdText(u.version)}** or later`).join("\n")
}

/** Each workaround text once, verbatim, with its sources and the findings it is given for. */
function workarounds(groups: WorkaroundGroup[]): string {
  if (groups.length === 0) return "Workarounds: none published for these findings."
  return "Workarounds, verbatim from the advisories, each with the findings it is given for:\n\n" + groups.map((g) =>
    `From ${mdText(g.sources.join(", "))}, for ${g.findings.length} finding(s): ${g.findings.map(mdText).join(", ")}\n\n${mdFence(g.text, "text")}`,
  ).join("\n\n")
}

function osUpdate(item: OsUpdateItem): string {
  const out: string[] = []
  out.push(`Packages built from **${mdText(item.sourcePackage)}** on this asset, updated together: ${item.binaries.map((b) => `${mdText(b.name)} ${mdText(b.version)}`).join(", ") || "none"}.`)
  out.push(`Target: the fixed version of the source package ${mdText(item.sourcePackage)}, from the distribution's newest build:\n\n` + item.upgradeTo.map((u) => `- ${mdText(u.from)} to **${mdText(u.version)}** or later`).join("\n"))
  const cmd = osCommands(item)
  if (cmd) {
    out.push("1. Check what would change (changes nothing):\n\n" + mdFence(cmd.check.join("\n"), "sh"))
    out.push("2. Update:\n\n" + mdFence(cmd.apply.join("\n"), "sh"))
    out.push("3. Confirm the installed versions:\n\n" + mdFence(cmd.verify.join("\n"), "sh"))
  }
  if (item.reboot) out.push("4. **Reboot** for the new kernel to run. heretix does not reboot anything; plan the window.")
  else if (item.restart.known) {
    out.push(item.restart.services.length > 0
      ? `4. ${mdText(restartText(item.restart.services))}`
      : "4. No running process had these packages loaded at the scan: no restart is known to be needed.")
  } else {
    out.push("4. Restart what uses the packages. Which services do is not known from this SBOM: find them with `needs-restarting -s` (dnf) or `needrestart -r l` (apt).")
  }
  return out.join("\n\n")
}

/**
 * An image's OS packages, all of them in one step: built again on the newest base, with no layer
 * cache, which also takes the newest build of the packages the Dockerfile installs itself (heretix
 * cannot tell which layer brought a package in, and with --no-cache it does not need to). The
 * source packages are a table inside the step, not steps of their own: there is nothing to do
 * for one of them that the rebuild does not do for all. Whether the newest base has the fixes is
 * not known here: the scan of the new image says.
 */
function imageRebuild(items: OsUpdateItem[], rebuild: RebuildItem | undefined, total: number): string {
  const how = [
    "1. If the Dockerfile pins the base image (a digest, a full patch tag) or package versions, update those pins first: a rebuild changes nothing they hold.",
    "2. Build on the newest base, without the layer cache:",
    "",
    mdFence("docker build --pull --no-cache -t <image> .", "sh"),
    "",
  ]
  const cleared = rebuild && [
    `Building the image again on the newest **${mdText(rebuild.base)}**${rebuild.built ? ` (built ${rebuild.built.slice(0, 10)})` : ""} clears about ${rebuild.alerts.length} of the ${total} finding(s).${rebuild.checkedAt ? ` Checked ${rebuild.checkedAt.toISOString().slice(0, 10)}.` : ""} ${REBUILD_ESTIMATE}`,
    "",
    findings(rebuild.alerts),
    "",
  ]
  if (items.length === 0) return ["## Rebuild the image", "", ...(cleared ?? []), ...how, "3. Scan the new image (see Verify)."].join("\n")
  const rows = items.map((i) => [
    mdText(i.sourcePackage),
    i.binaries.map((b) => mdText(b.name)).join(", "),
    [...new Set(i.upgradeTo.map((u) => u.from))].map(mdText).join(", "),
    [...new Set(i.upgradeTo.map((u) => u.version))].map((v) => `**${mdText(v)}**`).join(", "),
    `${i.alerts.length}${i.alerts.some((a) => a.isKev) ? " (KEV)" : ""}`,
  ].join(" | "))
  // The checks of every source package, under its name; when none needs a word, one line says so.
  const notes = items.flatMap((i) => i.checks.filter((c) => c.level !== "ok").map((c) => ({ ...c, text: `${i.sourcePackage}: ${c.text}` })))
  const list = notes.length > 0 ? notes : [{ level: "ok" as const, text: "Every target is at or above the fixed version of its findings." }]
  return [
    "## Rebuild the image",
    "",
    ...(cleared ?? []),
    rebuild
      ? "These OS packages have findings that the newest base does not clear: the Dockerfile installs them, or the base does not have the fix yet. Built without the layer cache, the image takes the distribution's newest build of those it installs without a pinned version:"
      : `The OS packages are updated by building the image again, not by changing a running container. One rebuild takes every source package below to its distribution's newest build:`,
    "",
    "| Source package | Packages | Installed | Target (or later) | Findings |",
    "|---|---|---|---|---|",
    ...rows.map((r) => `| ${r} |`),
    "",
    findings(items.flatMap((i) => i.alerts)),
    "",
    "Checks:",
    "",
    checks(list),
    "",
    ...how,
    rebuild
      ? "3. Scan the new image (see Verify): the scan says which of these the rebuild fixed as well."
      : "3. Scan the new image (see Verify). heretix cannot tell whether the newest base already has these fixes: the scan is the check.",
  ].join("\n")
}

function dependency(item: DependencyItem): string {
  const out: string[] = []
  if (item.kind === "via_direct") out.push(`The vulnerable packages come in through the direct dependencies **${item.roots.map(mdText).join(", ")}**. Upgrading them is the change; the versions the vulnerable packages must reach:`)
  else if (item.kind === "go_rebuild") out.push("The findings are in the Go standard library compiled into the binaries: rebuild them with a newer Go.")
  else out.push(`Ecosystem: ${mdText(item.ecosystem)}.`)
  if (item.kind === "package_update" && item.packages.length > 1) out.push(`Packages of this release with findings, updated together: ${item.packages.map(mdText).join(", ")}.`)
  out.push(upgrades(item))
  out.push("This change is made in the project that builds the asset, then the asset is collected and scanned again.")
  return out.join("\n\n")
}

/** Where the version heretix knows comes from decides how it learns the new one. */
function productRecheck(item: ProductItem): string {
  return item.manual
    ? "After the update, edit the package's version on the asset in heretix-management and scan again."
    : "After the update, collect the asset again and scan it (see Verify): the scan reads the new version."
}

function microsoftProduct(item: ProductItem): string {
  const steps = item.upgradeTo.map((t) => {
    const kbs = item.updates.find((u) => u.product === t.package && u.version === t.version)?.kbs ?? []
    const what = kbs.length > 0
      ? `${kbs.map((kb) => `[KB${kb}](${catalogUrl(kb)})`).join(" or ")}, or ${laterUpdateText(t.package)},`
      : `the update that brings build ${mdText(t.version)}, or ${laterUpdateText(t.package)},`
    return `Install ${what} the way you normally update this server.`
  })
  if (isWindowsServer(item.product)) steps.push("Restart the server: the update is not in effect until then. heretix does not restart anything; plan the window.")
  steps.push(productRecheck(item))
  return [
    `Update ${mdText(item.product)}:`,
    upgrades(item),
    [...new Set(steps)].map((s, i) => `${i + 1}. ${s}`).join("\n"),
    workarounds(item.workarounds),
  ].join("\n\n")
}

function product(item: ProductItem): string {
  if (isMicrosoftProduct(item.product)) return microsoftProduct(item)
  return [
    `Update ${mdText(item.product)} with the vendor's own means (firmware, installer), to the target or later on the line you run:`,
    upgrades(item),
    workarounds(item.workarounds),
    productRecheck(item),
  ].join("\n\n")
}

function noFix(item: NoFixItem): string {
  const out: string[] = []
  out.push("No release fixes these findings yet: apply a workaround, remove the package, accept the risk with a reason, or wait for the fix.")
  if (item.notDependedOn.length > 0) out.push(`Facts, not advice: nothing installed depends on ${item.notDependedOn.map(mdText).join(", ")} (an essential package may still need it).`)
  if (item.notInUse.length > 0) out.push(`No running process had ${item.notInUse.map(mdText).join(", ")} loaded at the scan.`)
  out.push(workarounds(item.workarounds))
  return out.join("\n\n")
}

function body(item: PlanItem): string {
  switch (item.kind) {
    case "image_rebuild": return ""
    case "os_update": return osUpdate(item)
    case "product_update": return product(item)
    case "no_fix": return noFix(item)
    default: return dependency(item)
  }
}

export function renderPlanMarkdown(doc: PlanDocument): string {
  const a = doc.asset
  const out: string[] = []
  out.push(`# Remediation plan: ${mdText(a.name)}`)
  out.push([
    `- ${a.assetType === "docker_image" ? "Image" : "Host"}: ${mdText(a.hostname)}`,
    `- OS: ${mdText(a.osName || "unknown")}`,
    `- Inventory: ${a.inventoryAt ? a.inventoryAt.toISOString() : "unknown"}${a.sbomTool ? `, ${mdText(a.sbomTool)}` : ""}`,
    `- Generated: ${doc.generatedAt.toISOString()} by heretix-management, for ${doc.alertCount} open finding(s)`,
  ].join("\n"))
  out.push("> Generated from the asset's data by code; nothing in it was written by a model. The checks say what code verified; everything else is for you to judge before approving. heretix runs none of these steps.")
  out.push("## Checks\n\n" + checks(doc.checks))
  if (doc.items.length === 0) out.push("No open findings: nothing to do.")
  // An image's OS packages are one rebuild, written once; the steps are what it does not fix.
  const isImageOs = (i: PlanItem): i is OsUpdateItem => i.kind === "os_update" && i.image
  const imageOs = doc.items.filter(isImageOs)
  const rebuild = doc.items.find((i) => i.kind === "image_rebuild")
  if (rebuild || imageOs.length > 0) out.push(imageRebuild(imageOs, rebuild, doc.alertCount))
  doc.items.filter((i) => !isImageOs(i) && i !== rebuild).forEach((item, i) => {
    out.push(`## ${i + 1}. ${mdText(item.title)}`)
    out.push(findings(item.alerts))
    if (item.checks.length > 0) out.push("Checks:\n\n" + checks(item.checks))
    out.push(body(item))
  })
  // Windows has no sudo: the same commands, from an elevated prompt.
  const windows = /^Windows\b/i.test(a.osName.replace(/^Microsoft /i, ""))
  const collect = windows ? "heretix-cli.exe collect --output sbom.json" : "sudo heretix-cli collect --output sbom.json"
  const upload = windows
    ? `heretix-cli.exe upload sbom.json --hostname "${printable(a.hostname).replace(/["`$%]/g, "?")}"`
    : `heretix-cli upload sbom.json --hostname ${shQuote(printable(a.hostname))}`
  out.push("## Verify\n\n" + [
    "Collect the asset again and scan it. Alerts whose package was updated are resolved by the scan; the plan worked when none of the findings above is still open."
      + (windows ? " Run the commands in a prompt opened as administrator." : ""),
    "",
    mdFence(a.assetType === "docker_image"
      ? `heretix-cli collect --image <new image> --output sbom.json\nheretix-cli upload sbom.json --hostname ${shQuote(printable(a.hostname))}`
      : `${collect}\n${upload}`, windows ? "" : "sh"),
  ].join("\n"))
  return out.join("\n\n") + "\n"
}
