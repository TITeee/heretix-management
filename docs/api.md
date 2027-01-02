# API reference

The console's own routes under `/api`. All of them need a signed-in session, except those that also accept an access token (marked below), one of which, `/api/mcp`, takes nothing else. heretix-api's search API is a separate service: see [heretix-api's docs](https://github.com/TITeee/heretix-api/blob/main/docs/api.md).

- **Session**: the console's sign-in cookie. Requests without one get a 401 with `{"error": ...}`; opened as a link in a browser, they are redirected to `/login`. Endpoints marked *admin* also need the Admin role.
- **Access token**: `Authorization: Bearer <token>`, created in **Settings → Access Tokens** with the `import`, `scan`, `remediate` and/or `read` scope ([importing-assets.md](importing-assets.md#uploading-from-ci)).
- **Errors** are JSON `{ "error": "..." }`. A missing record is `404`, a unique-constraint conflict (e.g. a hostname already in use) `409`.

## Assets

| Method | Path | Description |
|---|---|---|
| GET | `/api/assets` | List assets (`?search=` on name/hostname, `?limit=`) |
| POST | `/api/assets` | Create or update an asset from a CycloneDX SBOM (incremental import; anything but a CycloneDX SBOM, such as the old heretix-cli `inventory.json`, gets a 400). `name` sets the display name, which a re-import without one keeps; `hostname` (body, or `?hostname=` for a raw SBOM body) overrides the file's hostname; `dryRun: true` previews the match; the asset is scanned in the background after importing (`scan: { "queued": true }`, or `scan: { "paused": true, "message" }` while automatic scans are paused), and `?scan=true` waits for that scan and returns its counts. **Token**: `import` scope (plus `scan` for `?scan=true`) |
| POST | `/api/assets/import-csv` | Register assets and Advisory packages from parsed CSV rows; `commit: false` previews. The imported assets are then scanned in the background |
| GET | `/api/assets/[id]` | Asset detail |
| PATCH | `/api/assets/[id]` | Update `name`, `hostname` (unique), and `assetType` (manually registered assets). OS fields come from imports and are not editable. Audited |
| DELETE | `/api/assets/[id]` | Delete an asset |
| GET | `/api/assets/[id]/scan` | Whether a scan of the asset is under way: `{ "state": "waiting" \| "running" \| null }` |
| POST | `/api/assets/[id]/scan` | Scan the asset. Returns `{ newAlerts, resolvedAlerts, heldAlerts }`; `heldAlerts` counts alerts the scan kept open because too many would have been resolved at once. **Token**: `scan` scope |
| POST | `/api/assets/[id]/tags` | Add and remove the asset's tags: `{ "add": [tagIds], "remove": [tagIds] }` (either may be omitted). `add` takes asset tags only |
| POST | `/api/assets/[id]/packages` | Add a manual package. The asset is then scanned in the background (`scan`: `queued`, or `paused` while automatic scans are) |
| PATCH | `/api/assets/[id]/packages/[pkgId]` | Edit a manual package |
| DELETE | `/api/assets/[id]/packages/[pkgId]` | Delete a manual package |
| GET | `/api/assets/[id]/dependency-graph` | What depends on one vulnerable package: `?focus=<node id>` to start from (the most urgent by default), `?hops=` 1 to 8 (4), `?expand=<node ids>` (comma-separated) to draw every dependent of those nodes rather than the first eight. Returns the nodes it can start from (`targets`), the nodes and edges, and how many dependents are within the hops. OS packages are one node per source package |
| GET | `/api/assets/[id]/services` | The asset's open findings by the services that had the vulnerable packages loaded when heretix-cli collected it: the running kernel, the libraries most services load, and each service's own, with the services that need a restart. Empty for an asset without heretix-cli's runtime facts |
| GET | `/api/assets/[id]/remediation` | The asset's open and in-progress alerts grouped into changes to make and no-fix groups (`plan`), and the alerts ignored as accepted risk that now have a fixed version (`acceptedWithFix`). Each group carries its `count` and severity counts, not its alerts |
| GET | `/api/assets/[id]/remediation/updates` | The Microsoft updates (KB numbers) that bring the asset's Windows Server, .NET Framework, SQL Server and Exchange to the builds its plan asks for, read from heretix-api: `{ "updates": [{ "product", "version", "kbs": [...], "failed" }] }`. `failed`: heretix-api could not be asked for some |
| GET | `/api/assets/[id]/remediation/alerts` | One group's alerts, most urgent first (KEV, severity tier, CVSS): `?section=actions|noFix|accepted&key=<group key>&offset=0&limit=100` (limit at most 500). Returns `{ total, alerts }`; 404 once the group is gone |
| POST | `/api/assets/[id]/remediation/accept` | Accept no-fix alerts, named by `{ "alertIds": [...], "memo": "..." }` or by a whole no-fix group, `{ "groupKey": "deferred", "memo": "..." }` (the group's `key` from the plan; `""` for no fix status given). Sets each open/in-progress alert of this asset with no fixed version to Ignored (Accepted risk) and reopens it once a fix exists; other ids are skipped. Returns `{ accepted, skipped }`. Audited |
| GET | `/api/remediation/plan?hostname=<name>` | The host's OS updates as data, for `heretix-cli remediate`: per step the package manager, the packages to upgrade and what is installed, the version each must reach, the findings (total, KEV, worst severity; and the asset's open total and KEV count), whether a reboot or which services and processes need a restart, and counts of what a host cannot take as an OS update. No command in it. A host only: an image gets 400. Records `remediation_plan_fetched` in the audit log. **Token**: `remediate` scope |
| POST | `/api/remediation/runs` | `heretix-cli remediate` reports how a run on a host went: `{ "schema": 1, "hostname", "run", "cliVersion", "result", "exitCode", "checkOnly", "repositoriesAsked", "steps": [{ "sourcePackage", "status", "result", "notOffered", "newest", "needs", "findings": { "total", "kev" } }], "alerts": { "before": { "open", "kev" }, "after" }, "restart": { "services", "processes" }, "reboot" }` (at most 256 KB; other fields are ignored). Only a summary: no command output. With `repositoriesAsked`, why updates were left out replaces what the Remediation tab shows of the last report; a `checkOnly` run does nothing else. Any other is recorded as one `remediation_applied` line in the audit log, marked as reported by heretix-cli, and announced on Slack (at most five an hour per asset), and shown as the last run on the asset page; no package or alert changes. A host only: an image gets 400, an unknown hostname 404. Returns 201. **Token**: `remediate` scope |
| POST | `/api/mcp` | The read-only MCP server, for an AI agent ([mcp.md](mcp.md)): JSON-RPC over MCP's streamable HTTP, with the tools `list_assets`, `search_alerts`, `get_alert`, `search_packages` and `get_remediation_plan`. At most 64 KB a request and 60 tool calls a minute per token. Records `mcp_tool_called` in the audit log. A token only: a session gets 401, another site's page 403. **Token**: `read` scope |

## Alerts

| Method | Path | Description |
|---|---|---|
| GET | `/api/alerts` | List alerts |
| GET | `/api/alerts/[id]` | The alert |
| PATCH | `/api/alerts/[id]` | Update status (`open`, `in_progress`, `resolved` or `ignored`; anything else gets 400), ignore reason, VEX justification (each one of its known values, or empty to clear it; anything else gets 400), or memo |
| POST | `/api/alerts/refresh` | Refresh metadata (CVSS, severity, EPSS, KEV) of every open and in-progress alert |
| GET | `/api/alerts/events` | Events across all alerts (the Activity page) |
| GET | `/api/alerts/[id]/events` | One alert's events (its Timeline) |
| GET | `/api/alerts/[id]/tags` | The tags the alert falls under: `assetTags` on its asset, `packageTags` on its package name |
| GET | `/api/alerts/[id]/dependents` | What brings the vulnerable package in: its entry points (direct, or depended on by nothing), each with one shortest path and the count of other paths, OS packages grouped by source package; also the number of packages above it and of the services that load it |
| GET | `/api/alerts/[id]/vex-suggestions` | Judgments of the same finding on other assets |
| GET | `/api/alerts/[id]/chat` | AI Insight chat history |
| POST | `/api/alerts/[id]/chat` | Send a message to AI Insight |
| DELETE | `/api/alerts/[id]/chat` | Clear the alert's AI Insight conversation (recorded in the audit log as `ai_chat_cleared`) |

## VEX

| Method | Path | Description |
|---|---|---|
| GET | `/api/vex` | Export CycloneDX VEX (`?assetId=`, `?download=true`) |
| POST | `/api/vex/import` | Import a CycloneDX VEX document and apply it to matching alerts |

## Tags

| Method | Path | Description |
|---|---|---|
| GET | `/api/tags` | List tags |
| POST | `/api/tags` | Create a tag (`name`, `type`: `asset` or `package`, `color`, `description`) |
| GET | `/api/tags/[id]` | Tag detail: tagged assets or packages, with open alerts per severity tier |
| PATCH | `/api/tags/[id]` | Update a tag (default tags can't be changed) |
| DELETE | `/api/tags/[id]` | Delete a tag (default tags can't be deleted) |
| POST | `/api/tags/[id]/assets` | `{ "action": "add" \| "remove", "assetIds": [...] }` (a single `assetId` also works). Adding an already-tagged asset is a no-op |
| POST | `/api/tags/[id]/packages` | `{ "action": "add" \| "remove", "packageNames": [...] }` (a single `packageName` also works). Adding an already-tagged package is a no-op |

## Search

| Method | Path | Description |
|---|---|---|
| GET | `/api/search` | Vulnerability search, proxied to heretix-api |
| GET | `/api/search/suggest` | Package and product name suggestions for Search, with the vendors, ecosystems and data sets each name is found under. `unavailable: true` when heretix-api did not answer or refused the key |
| GET | `/api/catalog` | heretix-api's product catalog for the Add Package picker (`?q=`). `available: false` when heretix-api has none, with `unavailable: true` when it did not answer or refused the key |
| GET | `/api/packages` | Package names in the inventory (`?search=`, `?limit=`) |

## Settings

| Method | Path | Description |
|---|---|---|
| GET | `/api/settings` | Get settings |
| PATCH | `/api/settings` | Update settings |
| POST | `/api/settings/test` | Test the heretix-api connection |
| POST | `/api/settings/slack-test` | Send a test Slack message |
| POST | `/api/settings/ai-test` | Test the Anthropic connection |
| GET | `/api/settings/retention` | What a retention period would delete now: `?auditDays=365&scanDays=90` (empty or missing keeps everything); returns the row counts, the oldest row and the minimum days of each (*admin*) |
| GET | `/api/settings/sla` | Get the SLA settings |
| POST | `/api/settings/sla` | Update the SLA settings |
| POST | `/api/settings/sla/recalculate` | Recalculate due dates of open alerts (*admin*) |
| GET | `/api/settings/api-tokens` | List access tokens (*admin*) |
| POST | `/api/settings/api-tokens` | Create one: `name`, `scopes`, `expiresInDays` (1–365). The token is returned once (*admin*) |
| POST | `/api/settings/api-tokens/[id]/revoke` | Revoke a token (*admin*) |
| DELETE | `/api/settings/api-tokens/[id]` | Delete a revoked or expired token; an active one returns `409` (*admin*) |

## Audit log

| Method | Path | Description |
|---|---|---|
| GET | `/api/audit/export` | Every event of an Audit Log view as Excel or JSON: `format=xlsx` or `format=json`, with the page's own filters (`action`, `user`, `q`, `from`, `to`). Recorded in the audit log as `audit_exported` (*admin*) |

## Users

| Method | Path | Description |
|---|---|---|
| GET | `/api/users` | List users (*admin*) |
| POST | `/api/users` | Create a user (*admin*) |
| PATCH | `/api/users/[id]` | Update a user (*admin*) |
| DELETE | `/api/users/[id]` | Delete a user (*admin*) |
