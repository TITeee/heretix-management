/**
 * The commands of an OS update in a remediation plan (lib/remediation-plan.ts), shared by the
 * Markdown procedure and the shell script so the two never differ.
 *
 * Versions are not pinned: a Debian fixed version is the source package's, which a binary need
 * not carry (an epoch, a binNMU "+b1"), and the newest build in the repository is what carries the
 * fix. Whether the fix arrived is checked afterwards: on Debian and Ubuntu with dpkg against the
 * source version, everywhere by scanning again.
 *
 * Every name and version here has passed isSafeToken (osUpdateItem keeps the others out), and
 * each is single-quoted all the same.
 */
import type { OsUpdateItem } from "@/lib/remediation-plan"

export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}

/** Text from the data reduced to printable ASCII, for a script: no line break can end up in it. */
export function printable(s: string): string {
  return s.replace(/[^\x20-\x7E]/g, "?")
}

export type OsCommands = {
  /** Shows what would be updated, changing nothing. */
  check: string[]
  /** Updates the packages. */
  apply: string[]
  /** After the update: confirms the fixed version where the package manager can tell. */
  verify: string[]
}

/**
 * `pkgs` replaces the quoted package names, for the script: it passes `$p`, the ones a step found
 * installed (lib/remediation-plan-sh.ts), so a package removed since the scan is skipped instead
 * of an error that stops the script.
 */
export function osCommands(item: OsUpdateItem, pkgs = item.updatePackages.map(shQuote).join(" ")): OsCommands | null {
  if (!item.manager || item.updatePackages.length === 0) return null
  // A kernel runs only after a reboot, and its old package keeps the old version: what the
  // update installed is shown, and the running kernel is checked after the reboot.
  const kernelVerify = ["# After the reboot: the running kernel, then scan again", "uname -r"]
  switch (item.manager) {
    case "apt":
      return {
        check: ["apt-get update", `apt-get install --only-upgrade --simulate ${pkgs}`],
        apply: ["apt-get update", `apt-get install --only-upgrade -y ${pkgs}`],
        verify: item.reboot ? kernelVerify
          : item.debSourceFix
            ? debVerifyLines(item.binaries.map((b) => b.name), item.debSourceFix)
            : [`dpkg-query -W ${pkgs}`],
      }
    case "dnf":
      return {
        // check-update exits 100 when there are updates, 0 when there are none and 1 on an error;
        // "upgrade --assumeno" exits 1 for a declined update, which an error looks the same as.
        check: [`dnf check-update ${pkgs} || [ "$?" -eq 100 ]`],
        apply: [`dnf upgrade -y ${pkgs}`],
        verify: item.reboot ? [`rpm -q ${pkgs}`, ...kernelVerify] : [`rpm -q ${pkgs}`],
      }
    case "apk":
      return {
        check: ["apk update", `apk upgrade --simulate ${pkgs}`],
        apply: ["apk update", `apk upgrade ${pkgs}`],
        verify: item.reboot ? [`apk list --installed ${pkgs}`, ...kernelVerify] : [`apk list --installed ${pkgs}`],
      }
  }
}

/**
 * The check after the update (dpkg): each package's source version must be at or above the fix.
 * The source version, not the binary's own, which an epoch can put above any fix while the
 * package is not updated at all (bsdutils 1:2.41-5 is built from util-linux 2.41-5). The binaries
 * of one source package share its fix, so one loop checks them all.
 */
function debVerifyLines(names: string[], fix: string): string[] {
  return [
    `fix=${shQuote(fix)}`,
    `for p in ${names.map(shQuote).join(" ")}; do`,
    `  v=$(dpkg-query -W -f='\${source:Version}' "$p" 2>/dev/null || true)`,
    // A package removed since the scan needs no fix: it is said, and is not a failure.
    `  if [ -z "$v" ]; then`,
    `    echo "not installed: $p"`,
    `  elif dpkg --compare-versions "$v" ge "$fix"; then`,
    `    echo "fixed: $p $v"`,
    `  else`,
    `    echo "NOT FIXED: $p $v (needs $fix)"`,
    `    failed=1`,
    `  fi`,
    `done`,
  ]
}
