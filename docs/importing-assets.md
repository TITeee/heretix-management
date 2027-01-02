# Importing assets

An asset is one host, container image, project, or appliance, and its inventory is the packages installed on it. There are four ways to fill it:

| Source | Use for | How |
|---|---|---|
| heretix-cli SBOM | Servers, VMs, container images | **Assets → Import SBOM**, or an access token from CI |
| Trivy / Syft / cdxgen SBOM | Container images and projects you already scan with these | Same |
| Manual registration | Network appliances, software outside a package manager | **Assets → Add Manually**, then **Add Package** |
| CSV | Many appliances at once | **Assets → Import CSV** |

## SBOM import

Open **Assets → Import SBOM** and upload a CycloneDX JSON SBOM. Re-importing updates the asset incrementally: only added, changed, and removed packages are processed.

> **Not supported:** the `inventory.json` of older heretix-cli versions, which ended in heretix-management 0.4.0. An import of one is rejected (400). Update heretix-cli and collect a CycloneDX SBOM instead.

```bash
heretix-cli collect --image myapp:1.0 --name myapp --output sbom.json   # container image
heretix-cli collect --output sbom.json                                  # this host
trivy image --format cyclonedx --output sbom.json myapp:1.0
trivy fs    --format cyclonedx --output sbom.json ./my-project
syft myapp:1.0 -o cyclonedx-json=sbom.json
```

For an image, add `--check-rebuild` to learn about how many of its findings [a rebuild alone clears](alerts.md#remediation). heretix-cli then pulls the newest build of its base image.

Syft on Windows cannot scan Linux container images correctly; run it on Linux or macOS, or in its Docker image.

On a Windows Server host, heretix-cli's SBOM also carries the OS itself: the release, such as `Windows Server 2022`, at its full OS build. It is imported as a Microsoft advisory product, the same as one added by hand under **Advisory**, and checked against Microsoft's security updates. Windows Server 2016 to 2025 are covered. The SBOM also lists the server's installed optional features, so a CVE in a server role the server does not run is raised already ignored as **Not affected** (code not present) and not announced; the scan reopens it if the role is installed later. Without the feature list (an SBOM from an older heretix-cli, or one that could not read it) every CVE is an open alert. The asset's Packages tab shows the OS package with a badge of its number of installed features, or an amber "features unknown" when none was collected. The badge opens a table of the features with the role each one installs, a filter, and the list of roles that are not installed (the roles whose CVEs are set aside); the detail panel of a set-aside alert says why.

The programs Windows lists as installed ("Installed apps") come along too, from heretix-cli's `heretix:category: installed-program` components, and are shown in the asset's **Installed Programs** tab with their version, publisher and whom they are installed for (all users, or the accounts). **They are an inventory only and are not checked for vulnerabilities**: their names are free text that vulnerability sources do not use. They are not packages, so no count, scan, history or export includes them, and each import replaces the list. Software copied without an installer is not in it.

heretix-cli also reports Node.js and Python built from source outside a package manager, as the official `node` and `python` images install them under `/usr/local`. They are imported under their product catalog names (`Node.js`, `Python`) with the ecosystem `product`, checked against NVD and the CVE records, and updated as a product in the remediation plan. A Java runtime outside a package manager (such as Eclipse Temurin) is listed but not scanned, since NVD names only Oracle's exact releases.

Only a CVE in a role heretix-api can recognise is set aside this way:

- **Judged by role:** DNS Server, DHCP Server, Routing and Remote Access (RRAS), AD FS, Network Policy Server (NPS), Message Queuing, Remote Desktop Gateway, WSUS, IIS, AD CS (certificate services), Windows Deployment Services, Remote Desktop Licensing, Fax Server, OCSP responder and Network File System (NFS, server or client side).
- **Always open, not judged:** Hyper-V, AD DS (domain controllers) and Failover Cluster, whose parts member servers or guests also have; Print Spooler, SMB and Remote Desktop, which run on every server; WebDAV and iSCSI, whose CVE does not say whether the client or the server part is affected; the kernel, NTFS and the rest of the operating system.
- **Not reviewed yet (open):** Remote Desktop Services, HTTP.sys.

These roles cover about 9% of the CVEs heretix-api stores for Windows Server (for a Windows Server 2022 one monthly update behind in October 2026, 123 of its 977 findings); the rest always apply, since they sit in parts every server has. A CVE is set aside only when its role is recognised, so a CVE in a role that is not on this list stays open rather than being hidden by mistake. The full table, with the features each role needs, is in heretix-api's [data-sources.md](https://github.com/TITeee/heretix-api/blob/main/docs/data-sources.md#microsoft-windows-server).

The asset is scanned in the background right after the import, and its page updates when the scan is done. Scans take turns, so after many imports at once some wait for theirs. While [automatic scans are paused](operations.md), the import is saved and not scanned.

To update one particular asset, open it and click **Update from SBOM**. The asset's hostname is then used whatever the file says. Detection never uses vulnerabilities embedded in an SBOM (Trivy's `--scanners vuln`); it always goes through heretix-api.

Some imported packages are kept in the inventory but never scanned, such as development-only dependencies, kernel headers, and libraries the OS package manager installed. Each is labeled with the reason; see [how packages are classified](#reference-how-packages-are-classified).

### Which asset an import updates

An import is matched to an existing asset by **hostname**, not by its display name. The hostname comes from the SBOM's `metadata.component.name`:

- The **Hostname** field on the import page is pre-filled from the file and can be changed. Use it to keep updating one asset when a scanner puts a changing value there. Entering a hostname no asset has asks for confirmation, to catch typos.
- An existing asset keeps its display name unless you enter a new one.

Scanners fill the hostname differently for container images:

| Tool | Hostname for `myapp:1.0` | To track one image across tags |
|---|---|---|
| heretix-cli | `--name` if given, otherwise `myapp:1.0` | Always pass a fixed `--name myapp` |
| Trivy | `myapp:1.0` (no option to change it) | Set the **Hostname** field (or `?hostname=` from CI) to `myapp` |
| Syft | `myapp` (the tag goes in `metadata.component.version`) | Nothing to do; give each `--source-name` to keep tags apart instead |

For a directory scan, Trivy and Syft both use the scanned path.

### What a re-import changes

Packages are matched by name and ecosystem. Packages added by hand are never compared, so a re-import keeps them.

| Change | Effect |
|---|---|
| New package | Added, and recorded in the asset's Package Change History |
| Version changed | The package moves to the new version. Its open alerts move with it, keeping their history; the scan after the import resolves the ones the new version no longer has |
| No longer present | The package is removed. Its open alerts are **not** resolved, so review them by hand |

### SBOMs from Trivy and Syft

What was checked: SBOMs of 14 container images (Debian 12 and 13, Ubuntu 24.04, Alpine 3.21, AlmaLinux, Rocky Linux, Oracle Linux and Red Hat UBI 9, and the PostgreSQL, nginx, Node.js, Python, Go, Java and PHP images; all linux/arm64), made with Trivy 0.76.2 and Syft 1.57.1 in November 2026, were imported and compared with the package database of the image itself (dpkg, rpm, apk). The name, version and source package of every OS package matched, and the OS ecosystem was right for each. On one image, importing the same SBOM again, and importing the other tool's SBOM of the image into the same asset, changed no package or alert.

Limits to know:

- **A runtime that is not installed by a package manager is not scanned.** Syft lists what it recognizes from a binary, such as the Node.js, Python or Java an official image runs on, and PHP with its extensions, with the type `generic`; PEAR packages come as `pear`, and a component without a readable package URL as `unknown`. heretix-api has nothing to look these up by, so the scan does not send them, and the asset page and the scan history say how many were not scanned. In the images checked, Trivy did not list them. Either way, a vulnerability in the interpreter itself is not found unless it was installed from an OS package, or reported by heretix-cli (Node.js and Python, above).
- **Compilers in an image are scanned.** heretix-cli marks kernel packages and build tools in its SBOM, and heretix never scans them (see [how packages are classified](#reference-how-packages-are-classified)). Trivy and Syft carry no such mark, so heretix marks them itself on import, by the same rules, for a container image SBOM (`metadata.component.type` `container`): the kernel, kernel headers, binutils, make and the other build-only sources, and `-dev`, `-devel`, `-static` and `-headers` packages. A compiler such as `gcc-14` or `g++` is told apart only by dpkg's Section, which neither records, so it stays scanned: on `php:8.4-cli` heretix-cli sets 32 packages aside and a Trivy or Syft SBOM 23. A host or directory SBOM is not marked, since these packages may run there.
- **The platform has to be the one you run.** A scanner reads the image of one platform, and versions, and some package names, differ between platforms. Trivy, run from its container image on an arm64 host, read the amd64 image of a registry image until it was given `--platform`. Say which platform you mean, for Trivy with `--platform linux/arm64` or `--platform linux/amd64`.

## Appliances and manual packages

1. **Assets → Add Manually**: enter a name, hostname, and type.
2. On the asset page, **Add Package**:
   - **Advisory**: pick a vendor and product (Fortinet, Palo Alto Networks, Cisco, Sophos, SonicWall, Broadcom/VMware, Check Point, Ivanti, NetScaler, Microsoft, Oracle, Splunk, Apache HTTP Server, nginx, Apache Tomcat, Zabbix) and enter the version. Matched against vendor advisories. For Windows Server, pick the release, as a Server Core installation if it is one, and enter the full OS build including the last number, which each monthly update raises: `cmd /c ver` shows it (`10.0.20348.5761`).
   - **General**: a package name, version, and ecosystem, for software installed outside a package manager. At the top, **pick the product from heretix-api's catalog** (network devices, middleware, tools such as BIG-IP, Junos OS, GitLab, Jenkins) instead of typing a name. The package is then stored under the catalog's name with no ecosystem, and a search by that name asks only NVD and the CVE records, for exactly the vendor and product pairs shown under the entry: `Ivanti Automation` finds ivanti's `automation` and not nintex's. Products with a vendor-advisory list are picked under **Advisory**, which searches those advisories only. Without a catalog (an older heretix-api), or for a product not in it, type the name as before; the suggestions beside the box show the vendors, ecosystems and data sets that know each name.
   - **CPE**: a CPE 2.3 string.
   - **WordPress** (General, ecosystem `WordPress`): a site you cannot scan with heretix-cli (shared hosting). Name a plugin `plugin:<slug>`, a theme `theme:<slug>` and WordPress itself `core:wordpress`, where the slug is the directory under `wp-content/plugins` or `wp-content/themes`; heretix-cli names them the same way (`pkg:wordpress/plugin/<slug>@<version>`). Matched against the Wordfence feed, which heretix-api imports with an API key of its operator's own.
3. The asset is scanned as soon as the package is added, and the page updates when the scan is done. After a firmware update, **Edit** the package's version: that scans it again. While automatic scans are paused, use **Run Scan** after adding one.

Packages added by hand carry a `manual` badge and can be edited or deleted.

## CSV import

**Assets → Import CSV** registers many appliances at once. Each row is one asset plus one Advisory package; repeat a hostname to give an asset several packages.

| Column | Required | Notes |
|---|---|---|
| `name` | | Defaults to the hostname |
| `hostname` | yes | |
| `asset_type` | | `host` (default) or `docker_image` |
| `vendor` | yes | A vendor from the Advisory list |
| `product` | yes | A product of that vendor |
| `version` | yes | |
| `tags` | | Existing asset tag names, separated by `;` |

The imported assets are scanned in the background right after.

Every row is validated first (vendor and product against the Advisory catalog, unknown tags, duplicate rows), and the preview shows what each row will do. Nothing is written until you confirm. An asset whose hostname already exists is skipped unless you choose to add packages to it. At most 500 rows per import.

A row with a new version of a product the asset already has adds a second package; it does not replace the old version. After a firmware update, edit the version on the asset page instead, or remove the old package.

## Finding where something is installed

**Software** in the menu lists the packages and installed programs of every asset, one row per asset. Search by name, source package (`openssl` also finds `libssl3t64`) or publisher, and narrow by part of a version, by type (ecosystem, or installed program), by asset and by tag. As on the Alerts list, a row has the tags of its asset and those of its package. Exact names come first until a column is sorted by (versions by the numbers in them, `3.0.9` before `3.0.13`), and the count says on how many assets the matches are. The search, the filters and the order are in the address, so a view can be linked to.

It is for the moment when a vulnerability or a malicious release is known but not yet in the data that scans use, and for programs that are not checked at all. It says **where something is installed, not whether it is vulnerable**: a distribution can fix a vulnerability without changing the upstream version (`3.0.13-0ubuntu3.16`), so versions are not compared. **Alerts** counts the open alerts of the package on that asset, by severity, and links to them; `0` means that no scan has found any, and installed programs say *Not checked*.

## Uploading from CI

A CI job can upload an SBOM with an access token instead of a login. The asset is scanned in the background right after the import, or, with `?scan=true`, before the answer, which then has the counts.

1. **Settings → Access Tokens** (admin only): enter a name, scopes, and an expiry (30–365 days), then **Create Token**. The token is shown once; store it as a CI secret.
   - `import`: `POST /api/assets` (upload an SBOM)
   - `scan`: `POST /api/assets/[id]/scan`, and `?scan=true` on import
   - `remediate`: `GET /api/remediation/plan`, an asset's OS updates as data, read by `heretix-cli remediate`, and `POST /api/remediation/runs`, where it reports what it applied
   - `read`: `POST /api/mcp`, for an AI agent that reads assets, alerts, packages and remediation plans ([mcp.md](mcp.md)). CI does not need it: a token with it can read every vulnerability of every asset

   A token works on its scopes' endpoints only. It cannot sign in to the console or read users or settings, and only a `read` token can read alerts. Only its SHA-256 hash is stored. Revoke it from the same page; a revoked or expired token can then be deleted (its history stays in the audit log).

2. Post the SBOM as the request body:

   ```bash
   curl -fsS -X POST "https://heretix.example.com/api/assets?hostname=myapp&scan=true" \
     -H "Authorization: Bearer $HERETIX_TOKEN" \
     -H "Content-Type: application/json" \
     --data-binary @sbom.json
   ```

   - `hostname`: the asset to import into, overriding the file's own name. Set a fixed value for a Trivy SBOM, whose name includes the tag.
   - `scan=true`: wait for the scan (needs both scopes). The response includes `scan: { newAlerts, resolvedAlerts }`. If the scan fails, the response is **502** with the import already saved, so the job fails and can simply be re-run. While automatic scans are paused in Settings, the import is saved and the asset is not scanned: the response is 200/201 with `scan: { paused: true, message }`.

   - Without `scan=true` the `import` scope is enough: the response comes at once with `scan: { queued: true }`, and the token learns nothing of what the scan finds. Several imports of one asset in a row share one scan. A scan that fails shows on the asset page.

   GitHub Actions:

   ```yaml
   - run: trivy image --format cyclonedx --output sbom.json myapp:${{ github.sha }}
   - run: |
       curl -fsS -X POST "${{ vars.HERETIX_URL }}/api/assets?hostname=myapp&scan=true" \
         -H "Authorization: Bearer ${{ secrets.HERETIX_TOKEN }}" \
         -H "Content-Type: application/json" --data-binary @sbom.json
   ```

## Reference: how packages are classified

Details of what the importer reads from an SBOM. You don't need them for everyday use.

**OS release.** The point release a scanner records is normalized to the ecosystem heretix-api matches on: `rocky-9.3` becomes `Rocky Linux:9`, `debian-12.15` becomes `Debian:12`, and `alpine-3.20.10` becomes `Alpine:v3.20`.

**Direct or indirect dependency.** Read from heretix-cli's `heretix:direct` property, or from a CycloneDX dependency graph rooted at the scanned project (lockfile scans, cdxgen). For OS packages, heretix-cli marks as direct the packages no other installed package depends on, and the rest as indirect; the dependency graph tab shows how a vulnerable library is pulled in. Where neither exists (OS packages from other scanners or from older heretix-cli releases, installed-package scans without a lockfile, packages added by hand), the package is left unclassified rather than guessed.

**In use, used by, needs restart.** From heretix-cli's `heretix:in-use`, `heretix:used-by`, `heretix:needs-restart` and `heretix:restart-needed-by` properties, which it reads from `/proc` on a host scan (not for an image): whether a running process had one of the package's executables or libraries loaded, which systemd units those were, and whether a process still runs a file the package has since replaced (the upgrade is not in effect until it is restarted). "In use" is left undetermined for a package with no code of its own (data, configuration, a library for an interpreter), for other scanners and for older heretix-cli releases; it is never read as "not in use". Shown on the asset's packages (the **Used by** column, hidden until turned on under Columns, lists the services; **Used by** is also a filter, so `nginx.service` narrows the list to what it has loaded), offered as an Alerts filter and in the Excel export, counted in the Remediation tab's no-fix groups, and the source of the asset's Services tab ([alerts.md](alerts.md#services)). `restart-needed-by` (heretix-cli 0.7.1 and later) names the services that still run the old copy of an upgraded package.

**A host that reports every night.** An SBOM with the property `heretix:scheduled` = `true` in `metadata.properties` comes from a host set up with `heretix-cli schedule`. heretix-management then tells you on Slack when nothing has come from it for two days ([alerts.md](alerts.md#notifications-and-ai-insight)). The last imported SBOM decides: one without the property ends it.

The Assets page shows it in the **Schedule** column, which can be filtered, and the asset page under **Host status**:

| Schedule | Meaning |
|---|---|
| On | Reports every night |
| On, KEV updates | Reports every night and applies the updates that fix known exploited vulnerabilities (`--apply kev`; the SBOM has `heretix:scheduled-apply` = `kev`) |
| Stopped | Set up to report, but nothing has come for two days |
| Off | A host that does not report by itself |
| (empty) | Cannot have a schedule: an image, an appliance registered by hand, a Windows Server |

**What was last applied.** Once `heretix-cli remediate --apply` has run on a host, by hand or every night, **Host status** also has a **Remediation Applied** line: when, which source packages were fixed, updated or failed, and **Not all succeeded** when something needs a look. It is the host's own report and only the last run that tried an update; the audit log has every one (`remediation_applied`). It changes no alert: those follow the next upload and scan.

**What a host has to restart.** An alert is resolved once the fixed version is installed, but a program that was running keeps the old code until it is restarted. The **Restart** column of the Assets page, which can be filtered and sorted, and the asset page under **Host status** say so, from the runtime facts above:

| Restart | Meaning |
|---|---|
| Reboot | A newer kernel is installed than the one that runs |
| 3 services, 1 process | These still run a replaced file of an updated package; the tooltip and the asset page name them |
| Unknown | The SBOM has no runtime facts: another scanner, `--process-info=off`, or an older heretix-cli. Or none was needed at the last report, but the host has since stopped reporting (Schedule is Stopped) |
| (empty) | Nothing needs a restart, or it does not apply: an image, an appliance registered by hand, a Windows Server |

It is as of the last SBOM: after a restart it stays until the next upload. **Reboot** compares kernels of one flavor (`generic`, `aws`, `cloud-amd64`), and a host kept on an older kernel on purpose shows it too. A kernel replaced under the same package name (a Debian 12 point update) and Oracle Linux's `kernel-uek` are not seen.

**Searching packages.** The asset page's Packages tab has two search boxes: **Search packages** matches the package name, and **Version** matches the installed version (a part is enough, so `1.24` finds `1.24.0`). They combine with each other and with the filters beside them.

**Inactive kernels.** A host keeps its previous kernels after an update, and only the one it booted runs. heretix-cli (0.8.0 and later) marks the running kernel's packages (`kernel`, `kernel-core`, `kernel-modules`, `kernel-modules-core`, `kernel-modules-extra`; dpkg `linux-image-*` and `linux-modules-*`) "in use" and every other installed kernel's "not in use". A scan leaves those other kernels out, as an **Inactive kernel** on the Packages tab (Scope column and filter), and resolves their alerts with the reason "installed kernel that is not the running one"; without it each kernel CVE would be raised once per installed kernel. Nothing is left out unless the SBOM names a running kernel, so another scanner's SBOM, an older heretix-cli and an image are scanned as before. A kernel that was installed but not yet booted is left out the same way (the running one is what a scan reports). When the host boots another kernel and its SBOM is imported, the scan reopens the alerts of the one now running. On by default; Settings → Vulnerability API → **Inactive Kernels** switches it off, and the next scan of every asset reads the setting again.

**Unfixed findings.** Settings → Vulnerability API → **Unfixed Findings** (off by default) leaves out findings with no fix coming from the vendor; see [alerts.md](alerts.md#scanning).

**Excluded packages.** These stay in the inventory but are never scanned (`scope: excluded`), and the asset page shows why:

| Reason | Meaning |
|---|---|
| Dev-only | A development dependency that doesn't ship in a production build |
| Kernel / Build | Kernel headers and build tools present in an image but never run there (marked by heretix-cli, or on import for another scanner's image SBOM) |
| OS-managed | A language library (PyPI, npm, RubyGems, Maven, Go binary) installed by an rpm, deb, or apk package. Matching it at its upstream version would ignore the fixes the distro backports, so its findings come from the OS package instead |

How OS-managed is decided:
- heretix-cli uses the package databases' own file lists.
- For other scanners, it is inferred on RHEL-family, Fedora, Debian, and Ubuntu images from the paths where the distro installs language packages, such as `/usr/lib*/python3*/site-packages`, `/usr/lib/python3/dist-packages`, `/usr/lib/node_modules`, `/usr/share/gems`, and `/usr/share/java`. Packages installed with pip, npm, or gem go under `/usr/local` and are not affected.
- It is not inferred on Alpine or for Go binaries, where the path doesn't show who installed the package.

**License.** Read from each CycloneDX component's `licenses` (the SPDX id, SPDX expression, or free-text name, whichever is given), and stored exactly as written, without normalizing to SPDX. Package managers that use SPDX (npm, PyPI, Composer) give identifiers such as `MIT` or `Apache-2.0 OR BSD-3-Clause`. rpm and dpkg often give their own wording, such as `GPLv2+ and MIT`, so one license can appear under several spellings across assets. The asset page's Packages tab shows a License column, and both it and the Assets list have a **License** filter. Licenses are shown for inventory purposes only; no license policy is checked. An asset imported before this field existed gets its licenses on the next re-import.

Newer heretix-cli versions (after 0.5.3) write more of a package's licenses as SPDX: Debian's short names (`GPL-2+`, `Expat`) and the names Fedora used before SPDX (`GPLv2+`, `ASL 2.0`) become IDs such as `GPL-2.0-or-later` and `Apache-2.0` when their meaning is fixed, and the licenses of a deb are joined with `AND` (earlier versions wrote `OR`, as if they were a choice). Because licenses are stored as written, the same package then shows a different spelling after a re-import from a newer heretix-cli, and the **License** filter lists both until every asset has been re-imported.

**Fields the importer does not read.** An SBOM from a recent heretix-cli also carries `serialNumber`, `metadata.lifecycles`, `metadata.authors`, a component's `supplier` and `hashes`, and `compositions` (which lists the packages whose dependencies are unknown). They are for whoever receives the SBOM file; the importer ignores them, and the uploaded file itself is not kept (only the tool that wrote it is recorded, as the asset's SBOM Tool).
