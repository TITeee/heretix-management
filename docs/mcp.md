# AI agents over MCP (Beta)

heretix-management has a read-only [MCP](https://modelcontextprotocol.io) server at `POST /api/mcp`. An AI agent you already use can ask it what is vulnerable, how urgent it is and what to update, and combine that with what it can see on the server itself.

That second half is where it helps most. heretix knows which versions are installed, not how the software is configured, so an alert says that the installed version is affected and not that the vulnerable feature is in use. An agent that can also read the server's settings can check that.

> "List the overdue alerts of web-01. For each, read what the vulnerability needs, check on the server whether that applies, and draft a change request for the ones that do. Say what you could not check."

The names and fields of the tools may change while this is a Beta.

## Setup

1. In **Settings → Access Tokens** (admin only), create a token with the `read` scope only. Existing tokens do not get it.
2. Add the server to your agent. For Claude Code:

   ```bash
   claude mcp add --transport http heretix https://heretix.example.com/api/mcp \
     --header "Authorization: Bearer $HERETIX_TOKEN"
   ```

   Other clients need the same three things: the streamable HTTP transport, the URL, and the `Authorization` header. A client that can only sign in with OAuth cannot connect.

Use HTTPS ([tls-proxy.md](tls-proxy.md)): the token and the answers are readable on the way otherwise.

heretix does not reach into your servers. For the settings, give the agent its own way to read them, with an account that cannot change anything.

## Tools

| Tool | Answers |
|---|---|
| `list_assets` | Assets by name or tag: OS, tags, when the inventory was collected, the last scan, and how many alerts are open, in CISA KEV and overdue |
| `search_alerts` | Alerts by asset, tag, CVE, package, severity, KEV, SLA status, fix, in use and status, with the same rows and totals as the Alerts page. 25 at a time, at most 50 |
| `get_alert` | One alert in full: description, packages and the services that had them loaded, fixed version, the distribution's rating, workarounds, references, and the SLA with what the due date rests on |
| `search_packages` | Where a package or installed program is, and in which version |
| `get_remediation_plan` | What to update on an asset, step by step: versions, vulnerabilities fixed, reboot or restarts, the earliest due date and how many are overdue |

None of them changes anything. An alert the agent finds not to apply stays open, and overdue, until a person sets its status in the console.

**SLA.** The due dates are those of the console, by severity or by BOD 26-04 as set in Settings. `unscored` (not rated yet), `next_upgrade` (no date under BOD 26-04) and `disabled` (SLA tracking is off) are told apart, so that a missing date is not read as "no hurry".

**Age of the inventory.** `inventoryCollectedAt` is the timestamp of the last imported SBOM, which a scan does not change. It is empty for assets registered by hand, for SBOMs without a timestamp, and for those imported before this version until their next import. A package missing from an old inventory may be installed by now, and the tools say so.

## What to know before using it

- **The answers go to your AI.** Hostnames, installed software and open vulnerabilities are sent to whichever model the agent uses. heretix-management itself sends nothing: check that this is acceptable where the agent runs.
- **A `read` token reads every asset.** It cannot be limited to some. Give it an expiry, keep it out of repositories, and revoke it when it is no longer used.
- **Texts can carry instructions.** Vulnerability descriptions and workarounds are written by others. They are returned under `vendorText` and the agent is told to treat them as data, but no server can guarantee that a model will. Do not let an agent that reads them change servers without a person's approval.
- **The agent can be wrong.** Have it show what it checked, and read that before you close an alert on its word.

## Limits and records

- 60 tool calls a minute per token. Past that, a call is answered with how long to wait.
- Each call is in the audit log as `mcp_tool_called`: the token's name, the tool, its input, and how many rows it gave. A call refused for its input (an unknown field, a value out of range) reads nothing, and is neither recorded nor counted. An agent makes many calls, so consider a period under **Settings → Data retention** ([operations.md](operations.md#data-retention)).
- A request from a page of another site is refused, and a signed-in session does not replace the token.
- Protocol versions 2025-11-25 and earlier and 2026-07-28 are answered. There are no sessions and no streams to subscribe to.
