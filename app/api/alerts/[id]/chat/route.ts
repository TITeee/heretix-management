import { NextRequest, NextResponse } from "next/server"
import { prisma } from "@/lib/db"
import { auth } from "@/lib/auth"
import { requireAlertWriter } from "@/lib/team-access"
import type { Alert } from "@prisma/client"
import { AI_PROMPT_INTRO, AI_PROMPT_TASK } from "@/lib/ai-prompt-text"
import { languageInstruction } from "@/lib/ai-language"
import { getAIConfig, callAnthropic, AIError, type ChatMessage } from "@/lib/ai"
import { createAuditLog } from "@/lib/audit"
import { withApiErrorHandling } from "@/lib/api-handler"
import { BodyTooLargeError, readJsonBody } from "@/lib/request-body"

async function buildSystemPrompt(alert: Alert, language: string): Promise<string> {
  const asset = await prisma.asset.findUnique({
    where: { id: alert.assetId },
    include: { assetTags: { include: { tag: { select: { name: true } } } } },
  })
  const assetName = asset?.name || asset?.hostname || "unknown asset"
  const tags = asset?.assetTags.map((at) => at.tag.name).join(", ") || "none"

  const history = await prisma.alert.findMany({
    where: { externalId: alert.externalId, id: { not: alert.id } },
    orderBy: { resolvedAt: "desc" },
    take: 10,
    include: { asset: { select: { name: true, hostname: true } } },
  })

  const historyText = history.length === 0
    ? "No other alerts for this vulnerability exist in the system."
    : history.map((h) => {
        const otherAsset = h.asset.name || h.asset.hostname
        const parts = [`status=${h.status}`]
        if (h.resolveReason) parts.push(`reason="${h.resolveReason}"`)
        parts.push(`detected ${h.detectedAt.toISOString().slice(0, 10)}`)
        if (h.resolvedAt) parts.push(`resolved ${h.resolvedAt.toISOString().slice(0, 10)}`)
        return `- Asset "${otherAsset}": ${parts.join(", ")}`
      }).join("\n")

  return `${AI_PROMPT_INTRO}

Vulnerability: ${alert.externalId}
Package: ${alert.packageName}@${alert.packageVersion} (${alert.ecosystem})
CVSS: ${alert.cvssScore ?? "n/a"}${alert.cvssVector ? ` (${alert.cvssVector})` : ""}
Severity: ${alert.severity ?? "n/a"}
Known Exploited (CISA KEV): ${alert.isKev ? "yes" : "no"}
EPSS score: ${alert.epssScore ?? "n/a"}
Fixed version: ${alert.fixedVersion ?? "unknown"}
Summary: ${alert.summary ?? "n/a"}

Affected asset: ${assetName} (tags: ${tags})

Past handling of this same vulnerability (same ID) on other assets in this system:
${historyText}

${AI_PROMPT_TASK}${languageInstruction(language) ? `\n\n${languageInstruction(language)}` : ""}`
}

export const GET = withApiErrorHandling("alerts.chat.list", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const session = await auth()
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 })

  const { id } = await params
  const messages = await prisma.alertChatMessage.findMany({
    where: { alertId: id },
    orderBy: { createdAt: "asc" },
  })
  return NextResponse.json(messages)
})

export const POST = withApiErrorHandling("alerts.chat.send", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const { id } = await params
  const gate = await requireAlertWriter("alerts.chat.send", [id])
  if ("response" in gate) return gate.response
  const { session } = gate
  const body = await readJsonBody(req).catch((err) => {
    if (err instanceof BodyTooLargeError) throw err
    return {}
  })
  const userMessage: string | undefined = body.message

  const config = await getAIConfig()
  if (!config.enabled || !config.apiKey) {
    return NextResponse.json({ error: "AI is not configured. Set it up in Settings first." }, { status: 400 })
  }

  const alert = await prisma.alert.findUnique({ where: { id } })
  if (!alert) return NextResponse.json({ error: "Alert not found" }, { status: 404 })

  if (userMessage && userMessage.trim()) {
    await prisma.alertChatMessage.create({
      data: { alertId: id, role: "user", content: userMessage.trim() },
    })
  }

  const history = await prisma.alertChatMessage.findMany({
    where: { alertId: id },
    orderBy: { createdAt: "asc" },
  })

  const conversationMessages: ChatMessage[] = history.map((m) => ({
    role: m.role === "assistant" ? "assistant" : "user",
    content: m.content,
  }))

  if (conversationMessages.length === 0) {
    conversationMessages.push({ role: "user", content: "Please give me your initial analysis of this vulnerability." })
  }

  try {
    const system = await buildSystemPrompt(alert, config.language)
    const reply = await callAnthropic({
      apiKey: config.apiKey,
      model: config.model,
      system,
      messages: conversationMessages,
    })
    const saved = await prisma.alertChatMessage.create({
      data: { alertId: id, role: "assistant", content: reply },
    })
    return NextResponse.json(saved)
  } catch (err) {
    const status = err instanceof AIError ? err.status : 502
    const message = err instanceof Error ? err.message : "AI request failed"
    return NextResponse.json({ error: message }, { status })
  }
})

// Any signed-in user may clear it: anyone can start the conversation and it is shared,
// so no one person owns it. Recorded in the audit log, as it cannot be undone.
export const DELETE = withApiErrorHandling("alerts.chat.clear", async (
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) => {
  const { id } = await params
  const gate = await requireAlertWriter("alerts.chat.clear", [id])
  if ("response" in gate) return gate.response
  const { session } = gate
  const alert = await prisma.alert.findUnique({ where: { id }, select: { externalId: true } })
  if (!alert) return NextResponse.json({ error: "Alert not found" }, { status: 404 })

  const { count } = await prisma.alertChatMessage.deleteMany({ where: { alertId: id } })
  if (count > 0) {
    await createAuditLog({
      userId: session.user.id, userEmail: session.user.email,
      action: "ai_chat_cleared", target: id,
      detail: `${alert.externalId}: ${count} messages`,
    })
  }
  return NextResponse.json({ deleted: count })
})
