# Alerts

An alert is one vulnerability (CVE, GHSA, vendor advisory, or malicious-package `MAL-*` ID) found in one package version on one asset.

## Scanning

**Run Scan** on an asset page (or `POST /api/assets/[id]/scan`, or the scheduled scan) sends the asset's packages to heretix-api and reconciles the answer with the asset's alerts:

- A new finding becomes an **open** alert, with an SLA due date.
- A finding that is already an alert updates its metadata: CVSS, severity, EPSS, KEV, fixed version, the distro's rating and fix status.
- A finding that heretix-api now reports under a new ID (e.g. a CVE assigned to a GHSA) keeps its alert, renamed.
- An open alert that heretix-api no longer reports, for a package still in the inventory, is **resolved** automatically, and reopened if a later scan reports it again. What happens first depends on why it vanished:

  | Why | What the scan does | Resolve reason |
  |---|---|---|
  | The package was updated since the last scan, also by moving the OS to another release of the same distribution (Debian 12 to 13, an image built on a newer Alpine) | Resolves it at once | "Auto-resolved: no longer detected after the package was updated" |
  | The package is now excluded from scanning (see below) | Resolves it at once | "Auto-resolved: package is excluded from scanning" |
  | Nothing about the package changed; heretix-api just stopped reporting it (a rejected CVE, a corrected range, or a broken data load) | Waits: the alert stays open with a note in its detail panel, and is resolved if it is still unreported about three days after it was first missed and heretix-api has loaded the finding's sources again since then (with heretix-api 0.11.0 or later) | "Auto-resolved: no longer reported by heretix-api" |

  **Fresh data first:** a source that stops loading (a host that sleeps, a job that keeps failing) leaves the same gap for as long as it is down, so the three days alone prove nothing. The scan asks heretix-api when each source last completed a run, and an alert waits past the three days until every source its finding comes from has done so since it went missing: the Red Hat loads for a Red Hat finding (RHEL 8, RHEL 9 and the VEX feed, since a fix moves from one to the other), the OSV load of its ecosystem (and the Debian or Ubuntu tracker), the vendor's advisories for an appliance. A source heretix-api does not list holds nothing up; when heretix-api cannot be asked, the last source check is used, and an older heretix-api that does not say leaves the three days alone. A late source is already announced by the source check (Dashboard, and Slack when it is set up).

  **Safety stop:** if a scan would resolve the last kind for at least 10 alerts and at least 30% of the asset's open alerts at once, it resolves none of them. They stay open, the scan history shows how many were kept open, and Slack gets a warning (once, until a scan holds nothing again). Resolve them by hand from the Alerts list if the change is real. A package that is no longer in the inventory is never auto-resolved, and neither is one whose answer heretix-api cut short: when a package matches more findings than it returns for one package (a Windows Server many months behind on updates), heretix-api returns the most severe ones, so an alert missing from the answer may still apply.
- **What counts as resolved.** The dashboard (New vs Resolved, time to resolve) and the reports count an alert as resolved only when it was remediated: the package was updated, or a person resolved it. An alert a scan closed without a fix, because its package is excluded, it is an inactive kernel, the Unfixed Findings setting leaves it out, or heretix-api stopped reporting it, is not counted, though it is resolved in the alert list and its timeline. The reason is stored on the alert, so earlier resolutions are counted the same way.
- **Unfixed Findings** (Settings → Vulnerability API, **off by default**; needs heretix-api 0.11.0 or later) leaves out findings that have no fixed version and that the vendor has deferred, will not fix, or no longer supports. Findings on CISA KEV, or rated Critical or High by the vendor, are always kept; so is one the vendor lists as affected or under investigation. The next scan of each asset resolves their open alerts at once ("Auto-resolved: left out by the unfixed findings setting"); an alert that is in progress is left as it is. They are still there: nothing was fixed, so the resolved counts of the dashboard (the weekly trend, the time to resolve) and of the reports do not include them. The asset page and the scan history show how many the scan left out. An alert comes back when the setting is switched off (without a Slack notice) or when the finding changes: a fix, a KEV listing, or another status or rating from the vendor. Findings matched by a package's CPE are not affected.
- An alert accepted from the Remediation tab's *No fix available* group is **reopened** once heretix-api reports a fixed version for it ("Fix now available"). See [Remediation](#remediation).
- A Windows Server finding in a server role the server does not run (its SBOM lists the installed features, and none the role needs is among them) is set to **ignored** as *Not affected* (justification *code not present*), new or open alike, and is not announced in Slack. The scan **reopens** it if the role is installed later, or if the feature list is missing from a later SBOM. Changing such an alert's status or reason by hand makes it a person's decision, which the scan leaves alone. See [importing-assets.md](importing-assets.md#sbom-import).
- Excluded packages (dev-only, kernel/build, OS-managed; see [importing-assets.md](importing-assets.md#reference-how-packages-are-classified)) are not sent, and their earlier alerts are resolved at once.
- **An ecosystem heretix-api has not loaded** (npm or Alpine before its OSV load, for instance) gives every package of it an empty answer, which is not the same as no vulnerabilities. heretix-api names such ecosystems in its answer, and the scan records them. The asset page shows a warning with each ecosystem and how many of the asset's packages belong to it, the scan history shows `N not loaded`, and the alerts of those packages are left as they are, never closed on an empty answer. Load the ecosystem in heretix-api (Dashboard, OSV Ecosystems) and scan again. An older heretix-api does not say, and then nothing is shown.
- **A build heretix-api cannot judge** also gets an empty answer that says nothing: an Exchange Server on a cumulative update that is out of support, which Microsoft publishes no fix for, or, with a heretix-api later than 0.13, a Windows release it has no data for (Windows Server 2012 R2, Windows 11), a version that is not a full build number, and any Windows Server while the Microsoft data is not loaded. heretix-api names such builds in its answer (`coverage.unknownBuild`, heretix-api 0.13 and later), and the scan records them. The asset page shows a warning listing them with the reason, and their alerts are left as they are, never closed on an empty answer.
- **A package with more findings than heretix-api sends** (it sends at most 5,000 per package, an RHEL kernel's 6,000 or a Windows Server months behind on updates) gets only its most severe ones, known exploited first and then by CVSS, as alerts; the rest are not in the console. The asset page says so: a warning lists the packages with how many were returned of how many matched (`5,000 of 6,122`), the Open Alerts count reads `N+`, the package carries a badge in the Packages tab, and the scan history shows how many packages each scan cut. The mark clears on the next scan that is not cut. Such a package is also never auto-resolved from, since an alert missing from a cut answer may still apply.

**Refresh Metadata** on the Alerts page (under More, after a confirmation; and the daily refresh job) re-fetches CVSS, severity, EPSS, and KEV for every open and in-progress alert, without scanning:

| | Run Scan | Refresh Metadata |
|---|---|---|
| Scope | One asset's packages | Every open / in-progress alert |
| Asks heretix-api | Which vulnerabilities each package version has | The current data for each alert's ID |
| Creates or resolves alerts | Yes | No |
| Updates | CVSS, severity, EPSS, KEV, fixed version, distro rating, fix status | CVSS, severity, EPSS, KEV |

To bring one asset's alerts up to date, use **Run Scan** on its asset page: it updates the same fields, and more, for that asset alone. Refresh Metadata is for every asset at once.

**Rescan All** on the Assets page scans every asset now, as the scheduled scan does, after a confirmation. It runs in the background, one asset after another; the button shows how far it is (`Rescanning 12/50...`), you can leave the page meanwhile, and a message says how it ended. Only one scan of every asset runs at a time: while one is going (started there or by the schedule), Rescan All waits, and the scheduled scan skips its turn if a Rescan All is still running. Each finished Rescan All is recorded in the audit log (`assets_rescanned`).

The schedule (refresh 12:00 UTC; scan every three hours, at :45, by default) is in [operations.md](operations.md#scheduled-jobs).

## Lifecycle

`Open` → `In Progress` → `Resolved` or `Ignored`. Change it in the detail panel, or for many alerts at once from the Alerts list's checkboxes. For a row that stands for several binary packages, the panel's status, ignore reason and comment go to all of them. So do its notes, except to a package that has other notes of its own.

Ignoring an alert requires a reason, because `ignored` covers more than VEX's `not_affected`:

| Reason | Meaning | In the VEX export |
|---|---|---|
| **Not affected** | Vulnerable code is present but cannot be exploited here. Also needs a VEX justification (`code_not_reachable`, `code_not_present`, ...) | `state: not_affected` + justification |
| **False positive** | The finding itself is wrong, e.g. the wrong package or version matched | `state: false_positive` |
| **Accepted risk** | Exploitable, but the team decided not to act | Not exported; kept internally |

Accepted risk is withheld from the export on purpose: its faithful encoding (`exploitable` + `will_not_fix`) gives a consumer nothing to act on while stopping the finding from being suppressed in their own scans.

Status changes, memos (with author), CVSS and severity changes, KEV additions, the first appearance of a fixed version, ID changes, and VEX justifications are recorded on the alert's **Timeline**. **Alerts → Activity** lists these events across all alerts.

## Severity and SLA

Every count, chart, badge colour, filter, Slack rule, and due date uses the same **severity tier** (Critical / High / Medium / Low / N/A):

- The tier comes from the alert's **severity**, which is the rating on its CVSS score's own version. A CVSS v2 10.0 is High, because v2 has no Critical.
- Only when an alert has no severity is the tier taken from the score (9.0+, 7.0+, 4.0+, above 0).
- The score is shown as the number on the badge, coloured by the tier, with its CVSS version beside it in the detail panel.

**SLA due dates** (Settings → SLA) follow one of two rules: the severity tier (the default) or [BOD 26-04](#bod-26-04-due-dates). By severity, they come from the tier: Critical and High in hours, Medium and Low in days, and a fixed override for CISA KEV alerts. When a CVE joins KEV after its alert was raised, the KEV hours count from the scan or refresh that found it, and the due date is never later than the severity gives. An alert with no tier (unrated, or CVSS 0.0) has no due date and shows as *Unscored*. A due date is recalculated when the tier or KEV status changes. After changing the SLA settings, **Recalculate** applies them to existing open alerts. SLA tracking can be turned off, which hides the Due column and filter.

### BOD 26-04 due dates

With **Due dates follow: BOD 26-04**, due dates follow Table 1 of CISA's Binding Operational Directive 26-04 ([Prioritizing Security Updates Based on Risk](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk)) instead of the severity tier. The timelines are CISA's and cannot be edited; Settings shows the whole table. They come from four facts:

| Fact | Where it comes from |
|---|---|
| Publicly exposed | The asset has the default tag **Internet Facing**. Every other asset counts as not exposed, so tag the ones that are |
| In KEV | CISA's KEV catalog, via heretix-api |
| Automatable, Technical Impact | CISA's assessment of the CVE (Vulnrichment SSVC), via heretix-api. For a CVE that CISA has not assessed, and a finding with no CVE, the directive's own default applies: not automatable, total impact. The detail panel marks it as assumed |

- An alert gets 3 days (with forensic triage in the most serious cases), 14 days, 60 days, or **Next upgrade**. The last has no due date, is a choice of its own in the Due filter, and is left out of the report's on-time rate. The executive report's notes say how many there are, and its CSV has a column for them.
- Days count from detection or from the day CISA added the CVE to KEV, whichever is earlier, so an alert can be overdue as soon as it is raised. CISA gives that day without a time, so the alert is due when the last day ends (UTC).
- Dates are brought up to date after a scan, after the metadata refresh, when an asset gets or loses the Internet Facing tag, and when a closed alert is opened again. Switching between the two rules recalculates every open and in-progress alert.
- After upgrading from an earlier version, CISA's assessments are filled in by the next metadata refresh, or by a scan with heretix-api 0.16.0 or newer. Until then every CVE counts as not assessed.
- The detail panel shows the four facts behind an alert's timeline. The directive's other duties, such as the forensic triage itself and reporting to CISA, are not covered.

Shown next to the tier, never mixed into it:

| | What it is | Source |
|---|---|---|
| **EPSS** | Probability of exploitation in the next 30 days, with its percentile | FIRST, via heretix-api |
| **KEV** | Listed in CISA's Known Exploited Vulnerabilities | CISA, via heretix-api |
| **Distro Rating** | The distro's own rating of the CVE for this package: Ubuntu priority (`negligible`..`critical`), Debian urgency (`unimportant`..`high`), Red Hat impact (`low`..`critical`), and for a Windows Server finding Microsoft's rating (`Low`..`Critical`, shown as Microsoft). Each rates on its own scale | heretix-api, per package match |
| **Component** | The part of the product the vendor says the CVE is in, verbatim. Windows Server only today: Microsoft's tag (`Role: DNS Server`, `Windows Kernel`, `Windows NTFS`). Shown in the detail panel and in the Remediation list | heretix-api, per package match |
| **Fix Status** | Why there is no fix: *Affected*, *Fix deferred*, *Will not fix*, *Out of support*, *Under investigation*. Red Hat only today | heretix-api, per package match |

Distro Rating, Component and Fix Status are set by a scan, not by Refresh Metadata, since they belong to a package match rather than to the CVE. Both have a column (hidden by default) and a filter on the Alerts list. A Red Hat alert can show a Fixed in version and a fix status together when Red Hat's OVAL and VEX data disagree; both are shown as published.

## The Alerts list

- **Filters**: asset, status, detected (a range of days picked on the calendar, in your own time zone; `detectedFrom` / `detectedTo` in the URL take a UTC day or an ISO instant), severity, distro rating, fix status, risk (KEV / malware), ecosystem, source, tags, dependency (direct / indirect; both shows either), inventory (package still present or not), in use (whether a running process had the package loaded when heretix-cli collected the asset; "not determined" for packages without executables of their own, other scanners and older SBOMs), and SLA due. Each takes several values. The package search matches any package of a grouped row.
- **Grouping**: one CVE reported against several binary packages built from the same source package (e.g. binutils, or a kernel's `kernel-core`, `kernel-modules`, ...) is one row that lists every package.
- **Paging on the server**: the list loads one page at a time, so it stays fast with hundreds of thousands of alerts. Filters, searches, sort and page are in the URL, so a view can be bookmarked or shared and the back button returns to the previous one.
- **Bulk status change**: select rows to change their alerts' status together. Once every row of a page is selected, **Select all rows of this list** extends the change to every page of the current view; it is refused if the view has changed since (a scan added or resolved alerts), so nothing outside what was confirmed is touched. Ignoring stays one alert at a time, since it needs a reason.
- **Export**: Excel or JSON of every alert in the current view, all pages included (`GET /api/alerts/export?format=xlsx` or `format=json`, with the list's URL parameters). Narrow the view first to export the alerts of one tag or of chosen assets. The Excel file has one row per alert (the alerts of a grouped row each get their own): the alert ID, every column of the list and of the alert panel's Overview, and the alert's timeline as text in its last column, oldest event first. Dates are in UTC. A second sheet says when the file was made and with which filters. About 500,000 alerts take under a minute and make a file of about 70 MB; a view with more alerts than one Excel sheet holds (1,048,575) stops with an error part way, so narrow it with the filters. Workarounds are not included yet. Each export is recorded in the audit log (`alerts_exported`: who, the format, the filters, how many alerts). CSV is no longer offered.
- Badges elsewhere (asset pages, tags, dashboard) link here with the matching filter, and list exactly the alerts they counted. A package, version or source package they narrow to is shown as a filter that can be removed. The "24h" row of a dashboard card links to that asset's or package version's alerts detected since the instant the card counted from, so the list holds the alerts the row counted; the rest of the card links to the asset's or package's alerts as before.
- `/alerts?legacy=1` opens the previous list, which loads every alert into the browser. It is kept for one release and is impractical beyond tens of thousands of alerts.

## Counting by source package

**Counting by source or binary.** The Dashboard, the Assets list, the asset page and a tag's page count alerts in one of two units, chosen with the **Binary / Source** switch at the top right of each (beside the title on the Dashboard, on the breadcrumb row on the others). **Binary**, the default and what earlier versions counted, counts every alert, per binary package. **Source** counts findings: one per source package, version and vulnerability, which is what a row of the Alerts list is, so a CVE reported against the seven binary packages of a kernel counts once. The choice is kept for the browser (a cookie) and applies to every screen that follows it; the line under the switch says which unit the numbers are in. Counted by source, a finding is open while any of its binary packages' alerts is open or in progress, takes the most severe tier and the earliest due date among them, and is resolved when the last of them is: its time to resolve runs from the first detection to that last resolution, and it counts as remediated if any of them was. The Dashboard's recent and KEV lists show one row per finding, and Top Packages lists source packages. On the asset page the Remediation tab follows the switch in its counts (each change's alerts, KEV and severities, and the totals above them); the list a change opens to stays one row per alert, per binary package, and counted by source it says how many findings those rows are. The Packages tab follows the switch: in **Source** it lists one row per source package with its binary packages and its findings by severity, linking to the Alerts list narrowed to that source package. A package with no source package (a language package) is its own. The **Open Alerts** button at the top of the asset page follows the switch too: counted by source, it is the number of rows the Alerts list it opens shows.

## AlmaLinux and Rocky Linux: whose advisory a fix rests on

AlmaLinux and Rocky Linux publish advisories (ALSA, RLSA) only for what they have fixed, so heretix-api also matches them against Red Hat's own data, which says what is unfixed and fixes Red Hat shipped first. A fixed version can therefore come from either, and only the distribution's own advisory is what `dnf updateinfo` lists. Each alert with a fixed version is marked:

| Mark | Meaning |
|---|---|
| **AlmaLinux** / **Rocky Linux** | The distribution's own advisory matched the installed package. The fix is in its repositories, and `dnf updateinfo` lists it |
| **Red Hat only** | Only Red Hat's advisory names the fix. The distribution may not have released it yet, or may have released the package before publishing its advisory (`dnf check-update` shows it, `dnf updateinfo` does not) |

The mark is on the Alerts list (under **Fix available**), in the detail panel (**Fix source**, with the advisory linked to the distribution's errata page), and on the Packages tab (**Fix source**: how many of the package's open alerts with a fix have each mark; counted as findings in the Source view). Alerts with no fixed version get no mark: their fix status is Red Hat's, as the detail panel says. A scan keeps the mark current, so an advisory imported after an alert was raised changes it on the next scan.

**Distro data filter.** The Alerts list and the asset's Packages tab have a **Distro data** filter, shown when there are AlmaLinux or Rocky Linux alerts, to tell the findings the distribution's own data backs from those that rest on Red Hat's alone. **Distro advisory** keeps the alerts the distribution's own advisory names. **Red Hat only** keeps every other AlmaLinux and Rocky Linux alert: a fix only Red Hat's advisory names, and every finding with no fix, which only Red Hat's data reports (the distributions publish nothing about what they have not fixed). Alerts of any other distribution are left out while the filter is set. On the Packages tab a package is **Distro advisory** when at least one of its open alerts is, and **Red Hat only** when it has open alerts and none is; in the Source view, a source package is **Distro advisory** when one of its binary packages is. Since such a package can also hold alerts of the other kind, the tab shows beside the filter the open alerts of the chosen kind itself, by severity and on KEV like the Open Alert Summary (counted as the Binary / Source switch says), each badge linking to them on the Alerts list; the Open Alert Summary and the Open Alerts button above the tabs keep counting the whole asset. Combine it with **Fix available** or **Fix Status** to split Red Hat's findings further.

## Remediation

Every asset page (container image, host, or appliance) opens on a **Remediation** tab that groups its open and in-progress alerts by the change that fixes them, instead of listing one row per finding. Every alert lands in exactly one group; a group is only a view, and every decision is applied to the alerts inside it.

**Changes to make** (findings with a fixed version):

| Change | Groups |
|---|---|
| Rebuild the image | On a container image collected with `heretix-cli collect --check-rebuild`: the findings that are gone in the newest build of its base image. See *What a rebuild clears* below |
| Update an OS package | OS findings by source package (e.g. `openssh` and `openssh-clients` together) |
| Upgrade a direct dependency | A vulnerable package that the project depends on directly |
| Upgrade through direct dependencies | A vulnerable transitive package, under the direct dependencies that pull it in (from the SBOM's dependency graph). The version to raise them to is not worked out |
| Rebuild Go binaries | Findings in Go's standard library (`stdlib`), fixed by building with a newer Go |
| Update a product | A product registered by hand or by CSV import (appliance firmware, software outside a package manager), a Windows Server release from a heretix-cli SBOM, and Node.js or Python that heretix-cli found outside a package manager |
| Update a package | A language package whose place in the dependency graph is unknown. For Java projects known to release their libraries together (Tomcat, Spring, Netty, Jackson, Logback and others), the libraries of one version are one change: "Update org.apache.tomcat 10.1.16 (7 packages)". A library whose fix is only in another major version is named behind the target: "Upgrade to 5.3.42 or later (spring-web: 6.0.0 or later)" |

The version to upgrade to is the highest fixed version the advisories name, and always reads "or later": a project can skip that very version (Apache Tomcat went from 10.1.57 to 10.1.59), and heretix does not know which versions were released. Take the next one up.

**What a rebuild clears.** Many findings of an image are in the image it is built on (`FROM node:22-slim`). With `--check-rebuild`, heretix-cli records the package versions of that image's newest build in the SBOM, and the scan looks those up as well: an alert whose vulnerability is not found in the newer version goes into **Rebuild the image**, and the other changes are what the rebuild leaves. heretix-management itself never connects to a registry.

- The count is an estimate from the base image only; what the Dockerfile does to a package is not looked at. One it pins (`npm install -g npm@10.8.0`) is counted although a rebuild leaves it as it is. One it adds (`apt-get install ffmpeg`), or updates to newer than the base has, is not counted although a rebuild may fix it.
- **Fixes none of these alerts** usually means that the base has no newer build with fixes, as when its tag is no longer updated (`postgres:17.11` once 17.12 is out). The `FROM` then has to name a newer tag.
- The date it was checked is that of the SBOM. Collect the image regularly, weekly for example: right after a build there is nothing to clear.
- It is only shown. The alerts stay open until the rebuilt image is collected and scanned.

**Why an update is not on the host yet.** When `heretix-cli remediate` runs on a host, by hand or in the nightly run with `--apply kev`, it asks the host's repositories about every OS update of the plan, also those it does not apply. The change then says:

- **Not offered yet**: the repositories do not have the fixed version, with the newest one they have. A rebuild such as AlmaLinux or Rocky Linux gets some fixes days after Red Hat. If it stays this way, check the host's repositories and mirror.
- **Update failed** (in red) or **Updated, but still below the fix**: the log on the host says why.

Each says since when, and when it was last checked. It is the host's own report and only shown: no alert, count or due date changes with it. Only the last report counts, and it is dropped once the plan asks for another version or after 7 days without a new one. A host where `remediate` never runs, one that only reports every night included, has none of this.

Changes are ordered with KEV first, then by the worst severity, then by the number of findings. Each shows the fixed versions and lists its alerts, with the component each is in (for a Windows Server, Microsoft's tag); click one to open the detail panel. A group's alerts are loaded when it is expanded, the most urgent 100 first (KEV, then severity, then CVSS), with *Show more* for the rest, so a group of tens of thousands of alerts (an outdated kernel) opens at once.

For a Microsoft product (Windows Server, .NET Framework, SQL Server, Exchange) the change also names the **KB** that brings the target build, linked to the Microsoft Update Catalog, and for Windows Server that it needs a restart. A later update does as well, so the build decides whether the server is fixed, not whether that KB is installed. The KB is read from heretix-api when the tab is opened; when it cannot be, only the build is shown.

**No fix available** (findings with no fixed version) are grouped by the distro's fix status (Under investigation, Affected, Fix deferred, Will not fix, Out of support, or none given), with the distro ratings counted. Each group also counts, from the asset's last SBOM, how many of its alerts are in an OS package nothing else installed depends on and how many in a package no running process had loaded. Both are facts to weigh, not a recommendation: an essential package depends on nothing either, and a program that runs now and then is not seen. No upgrade resolves these, so each group can be left open to wait for a fix, or **accepted** at once: its alerts become Ignored with the reason Accepted risk (not exported to VEX) and an optional memo on each timeline, and each one reopens automatically when a scan finds a fixed version for it. Changing such an alert's status or reason by hand afterward drops the automatic reopening.

**Accepted, but a fix is now available** lists, grouped the same way as the changes, the alerts ignored as Accepted risk by hand that a later scan found a fixed version for. They stay ignored, since a hand-made acceptance may rest on more than the missing fix; open one to reconsider it.

### Exporting the plan

The groups can be taken away as a work procedure, for the people who make the change and approve it. Check each step against the asset before relying on it. **Export plan (Markdown)** at the top writes the whole plan. On a host with OS packages to update, **Export OS update script** writes those updates as one shell script; an appliance or a product registered by hand gets none, since it is updated by its vendor's own means. Everything in them is generated from the asset's data by code: nothing is written by a model, and heretix runs none of it. Each export is recorded in the audit log.

| Group | In the plan |
|---|---|
| Update an OS package, on a host | Every installed binary of the source package, updated together: a check that changes nothing, the update, a check of the versions afterwards, and the services to restart (those that had the packages loaded at the scan, when heretix-cli collected as root) |
| Update an OS package, on an image | One step for all of them: build the image again on the newest base without the layer cache (`docker build --pull --no-cache`), after updating any pin in the Dockerfile, then scan it. For an image collected with `--check-rebuild`, the step says first about how many findings that clears, and the rest is what may be left; otherwise heretix cannot tell whether the newest base has the fixes, and the scan is the check. The source packages are a table inside that step, with their targets, and the numbered steps are only what a rebuild does not fix (dependencies, no-fix findings) |
| Dependencies and Go | The versions to reach, to change in the project that builds the asset |
| Update a product | The target versions, to install with the vendor's own means (for a Microsoft product, the KB to install and, for Windows Server, the restart), and the workarounds until then |
| No fix available | The vendor's fix status, the workarounds, and the facts about the package (nothing depends on it, nothing had it loaded) |

Workarounds are written verbatim with their sources, each text once with the findings it is given for, the specific ones first. A vendor writes the same text for many CVEs (more than half of Red Hat VEX's say that no mitigation is available), which listed once per finding buried the few that say what to do.

Versions are not pinned in the commands: a Debian or Ubuntu fixed version is the source package's, which a binary need not carry (an epoch, a binNMU `+b1`), so the update takes the distribution's newest build, and the check afterwards compares the **source** version with dpkg. On RHEL-family and Alpine hosts it compares each package that has a finding with its own fixed version, using rpm or apk. A Debian or Ubuntu kernel is updated through its metapackage (`linux-image-amd64`, `linux-generic`), since a fixed kernel comes as a new package under a new name; a kernel needs a reboot, and the old one is reported until it is removed.

The plan starts with what code checked, for the whole plan and for each group: that every open finding is in exactly one step, that the target is at or above every fix in the group, a change of major version, a kernel or a library most processes load, whether the SBOM knows what runs, and findings matched without a version comparison. Workarounds are read from heretix-api for at most 50 findings of a group, the most urgent first; the plan says how many more there are, and which could not be read. Each group's table lists its 100 most urgent findings and counts the rest, which stay on the Remediation tab.

The script checks by default (`MODE=check`) and changes nothing; `MODE=apply` updates, then checks, and exits 1 when a step failed or a package did not reach its fix (a kernel is not judged: its fix runs only after the reboot, and the next scan confirms it). Each step updates only the packages still installed, so one removed since the scan is skipped and said. A step that fails, for example because the host's package manager is set to leave the package out (`exclude=`), is reported as `FAILED`, and the steps after it still run. The package lists are refreshed once, at the top. It stops on any host but the plan's (`FORCE=1` runs it anyway), and it never restarts or reboots anything: it prints the services to restart, apart from the processes outside a service (a shell, sudo) that only ending them or a reboot reaches, and asks for a reboot only when a kernel package was updated. Package names that are not plain package names (from an SBOM anyone with an import token could write) are left out of the commands, and the plan says so.

## Services

An asset collected by heretix-cli on the host, as root, also has a **Services** tab: its open findings by the services that run the vulnerable code. heretix-cli reads which files each running process has loaded (`/proc`), so a library's services include those that load it through another library, which the declared dependencies only say they might.

- **Running kernel**: the kernel's findings, used by the host itself rather than by one service. Its subpackages (`kernel-core`, `kernel-modules`, ...) are one row.
- **Loaded by most services**: libraries at least half of the services load (glibc, OpenSSL, zlib on a typical host), shown once instead of on every service. With fewer than four services nothing is put here.
- **Services** and **Other processes**: each systemd unit is listed under Services; login sessions and containers (systemd scopes) and the command of a process outside any unit (marked `process`) are listed under Other processes. Each shows the vulnerable packages it loads besides those, most urgent first (KEV, then severity, then count). Open one to see its packages, how many of their vulnerabilities have a fix, and links to their alerts.
- **Installed but not loaded**: a closed box under the summary, listing by source package the vulnerable packages that no running process had loaded, with the same counts and links to their alerts. A program that runs now and then is not seen, so this is not a promise that they are never used.
- **Restart**: the service still runs an old copy of a package that has been upgraded, so the upgrade is not in effect for it until it is restarted. With an SBOM from heretix-cli before 0.7.1, which does not say which processes hold the old copy, every service using the package shows **Restart?**.

Findings are counted by vulnerability, once per source package, so a kernel CVE that is on four subpackages counts once. What a service loads is what it had loaded when the SBOM was collected; a program that runs now and then is not seen. The tab is shown only for assets whose SBOM has these facts.

## The detail panel

Click an alert to open it:

| Tab | Contents |
|---|---|
| **Overview** | CVSS (with version), distro rating, EPSS, KEV, sources, summary; the package with its fixed version and fix status; the asset; the tags the alert falls under (the asset's tags and the package name's tags); status, ignore reason, memo; prior judgments of the same finding on other assets |
| **NVD** | CVSS metrics per version (each coloured by its own rating), CWE, references |
| **OSV** | Each OSV record: severity, the distro's rating, affected ranges, references |
| **Advisory** | Vendor advisories with their affected products. A row with no fix shows *All versions (no fix yet)* and the fix status. For a Red Hat or Oracle Linux alert, the advisory and the Affected Products rows for its own release and package (or source package) are marked **This alert** and listed first, as are a WordPress alert's own plugin, theme or core rows; other alerts get no mark. A Wordfence record (WordPress) also shows its **Copyright** notices (Defiant's, and MITRE's for a CVE) with a link to each license, and the license text behind a **License** toggle, which its license asks to go with it; the link to the record is its Reference. Shown when advisory data exists |
| **CNA** | The CVE Record's own data. Shown when available |
| **Dependents** | What brings the vulnerable package in: the entry points above it (packages marked direct, or that nothing depends on), each with one shortest path down to it and the number of other paths. OS packages are grouped by source package. Those whose services also run the vulnerable package come first, with the services named, then direct and vulnerable ones; metapackages, development dependencies and packages never run come last. Links to the Dependency Graph from this package, and to the Services tab when services load it. From the dependencies the SBOM records: lockfiles, Go modules, PyPI `site-packages`, and OS packages from heretix-cli 0.7.0 on (see the [coverage table](https://github.com/TITeee/heretix-cli/blob/main/docs/sbom.md#coverage-by-lockfile) for which source records them) |
| **Timeline** | The alert's events |
| **AI Insight** | Optional chat about the alert (below) |

The asset page also has a **Dependency Graph** tab: what depends on one vulnerable package, 1 to 8 hops up. It starts from the most urgent one (KEV, then severity, then count); **Starting from** picks another, and a link can name it (`?tab=graph&focus=<node id>`, as the Dependents tab does). To stay readable on an OS host, where nearly every package depends on glibc:

- OS packages are one node per source package (`openssl-libs` and `openssl` together).
- A node with more than eight dependents shows eight, those already drawn and direct, in-use and vulnerable packages first, and a **+N more** node that shows the rest when clicked.
- An edge is left out when the same dependency is reached through another drawn edge.

Which services run a vulnerable package is on the **Services** tab, which reads it from the running processes rather than from declared dependencies.

## VEX *(Beta)*

- **Export VEX** (`GET /api/vex`): ignored alerts as CycloneDX 1.6 VEX JSON, usable with `trivy image myapp --vex vex.json`. Accepted risk is not exported (see the reason table above).
- **Import VEX** (`POST /api/vex/import`): applies a CycloneDX VEX document's decisions to matching alerts and records them on the Timeline, and the import in the audit log (`vex_imported`). `not_affected` and `false_positive` ignore an alert, `resolved` and `resolved_with_pedigree` (or `fixed`) resolve it, `in_triage` (or `under_investigation`) sets it to In Progress, and any other state is skipped, as is `not_affected` without a CycloneDX justification. `affects[].ref` is looked up among the document's own components and otherwise read as a PURL; one that is neither (an id whose component is in another file) is skipped. Versions are read from the PURL (`pkg:npm/lodash@4.17.20`, with its `epoch`) or `affects[].versions[]`. A `pkg:generic/` PURL, which the export writes for what has no PURL type of its own (an appliance such as FortiOS, a Microsoft product), is matched by name and version. Version ranges (`vers:npm/>=4.0.0|<4.17.21`) are reported back rather than evaluated, since misjudging one would silently ignore an exploitable finding.
- **Prior judgments**: when the same finding (vulnerability, package, version, ecosystem) was already judged on another asset, the panel shows it with **Apply this judgment**. It is never applied automatically. Only `code_not_present` and `protected_by_compiler` describe the build itself; the other justifications describe the deployment, so the panel warns when reuse needs checking and flags assets whose tags differ.

## Notifications and AI Insight

- **Slack** (Settings → Notifications): a webhook message on new detections, severity changes, new KEV alerts, open or in-progress alerts that have just got a fixed version (a scan found one for an alert that had none; ignored and resolved alerts are not announced), or alerts a scan reopened (one it had auto-resolved that is detected again, or an accepted no-fix alert whose fix is now available), filtered by a minimum severity tier and by asset tags (KEV additions ignore the severity filter). **Count Alerts By** sets the unit of every message: **Binary package** (the default) counts and lists every alert; **Source package** counts one per source package, version and vulnerability and lists it once, named after the source package with the number of its binary packages, and each headline says "(by source package)". It is separate from the Source / Binary switch on the screens, which is kept per browser. Every message has the same layout however many alerts it carries: the asset's tags (five at most), the count per severity with a colour mark (🔴 Critical, 🟠 High, 🟡 Medium, 🔵 Low), the ten most severe entries (highest score first, 🔥 KEV marking a listed one) with "…and N more", and the packages with most entries. Use the test button to check the webhook.

  **Hosts that look after themselves** ([`heretix-cli schedule`](https://github.com/TITeee/heretix-cli/blob/main/docs/commands.md#report-every-night-schedule)) are announced when there is something to do or to know. The severity filter does not apply; the tag filter does, except for tokens:

  - **Updates applied:** what `heretix-cli remediate --apply` fixed on a host, what failed, and what to restart, by hand or in a nightly run. It is the host's own report, and at most five an hour are announced per asset; the audit log has every one.
  - **A host stopped reporting:** nothing came for two days from a host that is set up to report every night. Announced once, in one message for all such hosts, and again only after the host has reported in between. When heretix-management itself was down, hosts get about a day to report first. A host uploaded by hand or by CI is not watched.
  - **An access token expires within 14 days:** announced once, for every token made to last longer than 15 days.

  Problems with the system itself are sent without those filters: a scheduled scan that failed for some assets or could not run, a scheduled metadata refresh that failed, a scan that kept alerts open (the safety stop above), and a **heretix-api data source that is not updating**. For the last, heretix-management asks heretix-api every hour (`CRON_SOURCE_CHECK`; needs heretix-api 0.11.0 or later). A source is announced once when it has failed twice in a row or has had no successful run for three days (ten for Debian Source Packages), and once more when it updates again. One failure is often a passing outage that the next run fixes, so it is only shown on the dashboard, with every source that is failing, not updating or switched on but never loaded. A source switched off in heretix-api is not checked.
- **AI Insight** (Settings → AI): an optional chat per alert, powered by Anthropic's API. It is given the alert's CVSS, EPSS, and KEV data and how the same vulnerability was handled on other assets. Off by default; set the API key and model, and test the connection, in Settings. Settings → AI shows the instructions and the data that each request sends. The reply language can be set in Settings (Auto follows the language of the question). **Clear conversation** deletes the alert's whole conversation for all users, after a confirmation, and is recorded in the audit log (`ai_chat_cleared`). Opening the tab of an alert with no conversation asks first, and sends nothing to the API until you choose **Analyze**.

## Vulnerability Search

**Search** queries heretix-api directly, without an asset: by package name, version, and ecosystem; by CVE / OSV ID; by CPE 2.3 string; or by vendor and product in Advisory mode.

In package mode, **pick the product from the catalog** to search by its exact vendor and product instead of a name: `Ivanti Automation` finds ivanti's `automation` and not nintex's, which a search by the plain name `automation` mixes. The picked entry shows the NVD and CVE-record rows it asks, and no ecosystem is used. Otherwise type a name: the suggestions beside the box show the vendors, ecosystems and data sets that know each name, so a name shared by several vendors is visible before searching.

A search returns up to 5,000 results, newest first, shown 100 at a time (**Show more** adds the next). When more match, the count says so; enter a version to narrow it. In Advisory mode, Windows Server is under **Microsoft**: enter the full OS build as the version (`10.0.20348.5761`, shown by `cmd /c ver`) to see the CVEs that server is missing. The same vendor lists Exchange Server (the build of `ExSetup.exe`, `15.2.1544.25`), SQL Server (the build of an instance, `16.0.4335.5`) and the .NET Framework per release and server (the highest file version of its runtime, `4.8.9366.0`). Each result shows the version that fixes it, where heretix-api knows one, and the vendor's or distro's own rating.

When heretix-api cannot judge what was searched (an ecosystem that is not loaded, a Windows version that is not a full build number, an Exchange update out of support), the search says **Could not be checked** with the reason instead of *No vulnerabilities found*. **Search Vulnerabilities** in the dialog that adds a package to an asset does the same. Both need a heretix-api later than 0.13.
