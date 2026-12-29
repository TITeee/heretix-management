import { describe, it, expect } from "vitest"
import { readdirSync, readFileSync } from "node:fs"
import path from "node:path"
import ts from "typescript"

// Reads the sources for calls that need care each time they are used, and fails on one in a place
// that is not listed. A new place is added to its list with the reason.

/** What a file may use, and why. */
const ALLOWED: Record<string, Record<string, string>> = {
  fetch: {
    "lib/fetch-no-redirect.ts": "the one place requests leave the server from; it refuses redirects",
    "lib/api-client.ts": "runs in the browser, calls this app's own API",
  },
  "unsafe SQL": {
    "lib/test-utils/db.ts": "empties the test database, a fixed statement",
  },
  "Prisma.raw": {
    "lib/alerts/query.ts": "a column name from a fixed list (SortColumn)",
    "lib/reports/history.ts": "a table alias written in the code",
  },
  "raw HTML": {
    "components/ui/chart.tsx": "a style sheet of the chart's own colors",
  },
  "starting programs": {},
  "running text as code": {},
  "another HTTP client": {
    "lib/url-guard.ts": "net.isIP only, which sends nothing",
  },
}

const ROOT = path.resolve(import.meta.dirname, "..")
const SKIPPED = new Set(["node_modules", "public", "docs"])
const PROGRAM_MODULES = /^(node:)?(child_process|cluster|worker_threads)$/
const EVAL_MODULES = /^(node:)?vm$/
const HTTP_MODULES = /^((node:)?(http|https|http2|net|tls|dgram)|axios|undici|got|node-fetch)$/

function sourceFiles(dir = ROOT): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name)
    if (e.isDirectory()) return e.name.startsWith(".") || SKIPPED.has(e.name) ? [] : sourceFiles(full)
    return /\.(ts|tsx|mts|js|mjs)$/.test(e.name) && !/\.test\.tsx?$|\.d\.ts$/.test(e.name) ? [full] : []
  })
}

/** The risky things `text` does, by the names of ALLOWED. */
function riskyUses(file: string, text: string): string[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, file.endsWith("x") ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const first = source.statements[0]
  // A client component's requests come from the browser, which holds none of the server's secrets.
  const inBrowser = !!first && ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression) && first.expression.text === "use client"
  const found: string[] = []
  const fromModule = (name: string) => {
    if (PROGRAM_MODULES.test(name)) found.push("starting programs")
    if (EVAL_MODULES.test(name)) found.push("running text as code")
    if (HTTP_MODULES.test(name)) found.push("another HTTP client")
  }
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && !node.importClause?.isTypeOnly) fromModule((node.moduleSpecifier as ts.StringLiteral).text)
    if (ts.isCallExpression(node)) {
      const [arg] = node.arguments
      const callee = node.expression
      if ((callee.kind === ts.SyntaxKind.ImportKeyword || callee.getText() === "require") && arg && ts.isStringLiteralLike(arg)) fromModule(arg.text)
      if (callee.getText() === "eval") found.push("running text as code")
    }
    if (ts.isNewExpression(node) && node.expression.getText() === "Function") found.push("running text as code")
    // Any mention, so that `const f = fetch` counts too; `x.fetch` is another object's method.
    if (ts.isIdentifier(node) && node.text === "fetch" && !inBrowser) {
      const owner = ts.isPropertyAccessExpression(node.parent) && node.parent.name === node ? node.parent.expression.getText() : null
      if (owner === null || owner === "globalThis") found.push("fetch")
    }
    if (ts.isIdentifier(node) && /^\$(query|execute)RawUnsafe$/.test(node.text)) found.push("unsafe SQL")
    if (ts.isPropertyAccessExpression(node) && node.getText() === "Prisma.raw") found.push("Prisma.raw")
    if (ts.isIdentifier(node) && node.text === "dangerouslySetInnerHTML") found.push("raw HTML")
    ts.forEachChild(node, visit)
  }
  visit(source)
  return [...new Set(found)]
}

describe("risky code", () => {
  const uses = sourceFiles().map((full) => {
    const file = path.relative(ROOT, full).split(path.sep).join("/")
    return { file, risks: riskyUses(file, readFileSync(full, "utf8")) }
  })

  it("is only where it is listed", () => {
    expect(uses.length).toBeGreaterThan(200)
    expect(uses.flatMap(({ file, risks }) => risks.filter((r) => !ALLOWED[r][file]).map((r) => `${file}: ${r}`))).toEqual([])
  })

  it("is still where it is listed", () => {
    const listed = Object.entries(ALLOWED).flatMap(([risk, files]) => Object.keys(files).map((file) => ({ risk, file })))
    expect(listed.filter(({ risk, file }) => !uses.find((u) => u.file === file)?.risks.includes(risk))).toEqual([])
  })

  it("is recognized", () => {
    const cases: [string, string[]][] = [
      [`await fetch("https://x")`, ["fetch"]],
      [`const f = globalThis.fetch`, ["fetch"]],
      [`"use client"\nfetch("/api/tags")`, []],
      [`handler.fetch(req)`, []],
      [`prisma.$queryRawUnsafe("x" + y)`, ["unsafe SQL"]],
      [`prisma.$queryRaw\`SELECT \${x}\``, []],
      [`Prisma.sql\`\${Prisma.raw(x)}\``, ["Prisma.raw"]],
      [`import { exec } from "node:child_process"`, ["starting programs"]],
      [`await import("child_process")`, ["starting programs"]],
      [`eval(x); new Function(x)`, ["running text as code"]],
      [`import axios from "axios"`, ["another HTTP client"]],
      [`// fetch("x") and eval(x)`, []],
    ]
    for (const [code, risks] of cases) expect(riskyUses("x.ts", code), code).toEqual(risks)
  })
})
