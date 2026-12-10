/**
 * The unit alerts are counted in on the console's summary screens (dashboard, asset list,
 * asset page, tag pages):
 *
 *   binary  every alert, one per binary package. The default, as every earlier version
 *           counted.
 *   source  one per asset, source package, its version and vulnerability (Alert.findingKey),
 *           the unit the Alerts list shows a row for. A kernel split into seven binary
 *           packages that all report one CVE is one.
 *
 * The choice is the user's, kept in a cookie so every screen counts the same way, and read by
 * the server, which does the counting. Slack and the reports always count by source.
 */
export type CountUnit = "source" | "binary"

export const COUNT_UNIT_COOKIE = "heretix-count-unit"
export const DEFAULT_COUNT_UNIT: CountUnit = "binary"

export function parseCountUnit(value: string | undefined | null): CountUnit {
  return value === "source" ? "source" : DEFAULT_COUNT_UNIT
}

/** What a count in this unit is called, for the line beside it. */
export function countUnitNote(unit: CountUnit): string {
  return unit === "source"
    ? "Counted per source package, version and vulnerability, as the Alerts list shows them."
    : "Counted per binary package: one CVE in a package split into several is counted once for each."
}
