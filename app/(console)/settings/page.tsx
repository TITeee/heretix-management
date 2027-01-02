"use client"

import { useState, useEffect } from "react"
import Link from "next/link"
import { ExternalLink } from "lucide-react"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { AI_MODELS, DEFAULT_AI_MODEL, isListedAiModel } from "@/lib/ai-models"
import { AI_PROMPT_DATA, AI_PROMPT_INTRO, AI_PROMPT_TASK } from "@/lib/ai-prompt-text"
import { AI_LANGUAGES, AI_LANGUAGE_LABELS } from "@/lib/ai-language"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/tabs"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
} from "@/components/ui/breadcrumb"
import type { SlaConfig, SlaMode } from "@/lib/sla"
import { BOD_TABLE, BOD_TIMELINES } from "@/lib/bod-26-04"
import { DEFAULT_SLA_CONFIG } from "@/lib/sla"
import { ApiTokensTab } from "./api-tokens-tab"
import { RetentionTab } from "./retention-tab"

type Tag = { id: string; name: string; color: string | null; type: string }

export default function SettingsPage() {
  const [vulnApiUrl, setVulnApiUrl] = useState("")
  const [vulnApiKey, setVulnApiKey] = useState("")
  // As loaded or last saved: Save sends only what was changed, so that a value from the environment stays there.
  const [savedApi, setSavedApi] = useState({ url: "", key: "" })
  const [apiKeyInEnv, setApiKeyInEnv] = useState(false)
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [saveError, setSaveError] = useState("")
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<{ ok: boolean; msg: string } | null>(null)

  // Slack settings
  const [slackEnabled, setSlackEnabled] = useState(false)
  const [slackWebhookUrl, setSlackWebhookUrl] = useState("")
  const [slackMinSeverity, setSlackMinSeverity] = useState("ALL")
  const [slackCountUnit, setSlackCountUnit] = useState("binary")
  const [slackFilterType, setSlackFilterType] = useState("all")
  const [slackTagIds, setSlackTagIds] = useState<string[]>([])
  const [slackSaving, setSlackSaving] = useState(false)
  const [slackSaved, setSlackSaved] = useState(false)
  const [slackSaveError, setSlackSaveError] = useState("")
  const [slackTesting, setSlackTesting] = useState(false)
  const [slackTestResult, setSlackTestResult] = useState<{ ok: boolean; msg: string } | null>(null)
  const [assetTags, setAssetTags] = useState<Tag[]>([])

  // AI settings
  const [aiEnabled, setAiEnabled] = useState(false)
  const [aiApiKey, setAiApiKey] = useState("")
  const [aiModel, setAiModel] = useState("")
  const [aiLanguage, setAiLanguage] = useState("")
  const [aiModelCustom, setAiModelCustom] = useState(false)

  // Automatic scans
  const [scansPaused, setScansPaused] = useState(false)
  const [pauseSaving, setPauseSaving] = useState(false)
  const [pauseError, setPauseError] = useState("")
  // Installed kernels the host did not boot: left out of scans unless switched off.
  const [excludeInactiveKernels, setExcludeInactiveKernels] = useState(true)
  const [kernelSaving, setKernelSaving] = useState(false)
  const [kernelError, setKernelError] = useState("")
  const [excludeUnfixed, setExcludeUnfixed] = useState(false)
  const [unfixedSaving, setUnfixedSaving] = useState(false)
  const [unfixedError, setUnfixedError] = useState("")
  const [aiSaving, setAiSaving] = useState(false)
  const [aiSaved, setAiSaved] = useState(false)
  const [aiSaveError, setAiSaveError] = useState("")
  const [aiTesting, setAiTesting] = useState(false)
  const [aiTestResult, setAiTestResult] = useState<{ ok: boolean; msg: string } | null>(null)

  // SLA settings
  const [slaConfig, setSlaConfig] = useState<SlaConfig>(DEFAULT_SLA_CONFIG)
  const [slaSaving, setSlaSaving] = useState(false)
  const [slaSaved, setSlaSaved] = useState(false)
  const [slaError, setSlaError] = useState("")
  // The mode the saved due dates follow: saving another one recalculates them all.
  const [savedSlaMode, setSavedSlaMode] = useState<SlaMode>(DEFAULT_SLA_CONFIG.mode)
  const [slaRecalculating, setSlaRecalculating] = useState(false)
  const [slaRecalcResult, setSlaRecalcResult] = useState<{ updated: number; total: number } | null>(null)

  useEffect(() => {
    fetch("/api/settings")
      .then((r) => {
        if (!r.ok) return {}
        return r.json().catch(() => ({}))
      })
      .then((data: Record<string, string>) => {
        const api = { url: data.HERETIX_API_URL ?? "", key: data.HERETIX_API_KEY ?? "" }
        setVulnApiUrl(api.url)
        setVulnApiKey(api.key)
        setSavedApi(api)
        setApiKeyInEnv(data.HERETIX_API_KEY_IN_ENV === "true")
        setSlackEnabled(data.SLACK_ENABLED === "true")
        setSlackWebhookUrl(data.SLACK_WEBHOOK_URL ?? "")
        setSlackMinSeverity(data.SLACK_MIN_SEVERITY ?? "ALL")
        setSlackCountUnit(data.SLACK_COUNT_UNIT === "source" ? "source" : "binary")
        setSlackFilterType(data.SLACK_FILTER_TYPE ?? "all")
        try { setSlackTagIds(JSON.parse(data.SLACK_TAG_IDS ?? "[]")) } catch { setSlackTagIds([]) }
        setAiEnabled(data.AI_ENABLED === "true")
        setAiApiKey(data.AI_API_KEY ?? "")
        setAiModel(data.AI_MODEL ?? "")
        setAiModelCustom(!!data.AI_MODEL && !isListedAiModel(data.AI_MODEL))
        setAiLanguage(data.AI_LANGUAGE ?? "")
        setScansPaused(data.SCANS_PAUSED === "true")
        setExcludeInactiveKernels(data.EXCLUDE_INACTIVE_KERNELS !== "false")
        setExcludeUnfixed(data.EXCLUDE_UNFIXED_FINDINGS === "true")
      })
    fetch("/api/tags")
      .then((r) => r.ok ? r.json() : [])
      .then((tags: Tag[]) => setAssetTags(tags))
    fetch("/api/settings/sla")
      .then((r) => r.ok ? r.json() : DEFAULT_SLA_CONFIG)
      .then((config: SlaConfig) => { setSlaConfig(config); setSavedSlaMode(config.mode) })
  }, [])

  // The server refuses a value it cannot use (an unusable URL, say) with 400.
  // Returns its message, or "" when the settings were saved.
  async function saveSettings(values: Record<string, string>): Promise<string> {
    try {
      const res = await fetch("/api/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(values),
      })
      if (res.ok) return ""
      const data = await res.json().catch(() => ({}))
      return data.error ?? "Failed to save"
    } catch {
      return "Network error"
    }
  }

  async function toggleScansPaused() {
    const next = !scansPaused
    setPauseSaving(true)
    const error = await saveSettings({ SCANS_PAUSED: next ? "true" : "false" })
    setPauseSaving(false)
    setPauseError(error)
    // A full reload, so the banner at the top of every page follows at once.
    if (!error) window.location.reload()
  }

  async function toggleExcludeInactiveKernels() {
    const next = !excludeInactiveKernels
    setKernelSaving(true)
    const error = await saveSettings({ EXCLUDE_INACTIVE_KERNELS: next ? "true" : "false" })
    setKernelSaving(false)
    setKernelError(error)
    if (!error) setExcludeInactiveKernels(next)
  }

  async function toggleExcludeUnfixed() {
    const next = !excludeUnfixed
    setUnfixedSaving(true)
    const error = await saveSettings({ EXCLUDE_UNFIXED_FINDINGS: next ? "true" : "false" })
    setUnfixedSaving(false)
    setUnfixedError(error)
    if (!error) setExcludeUnfixed(next)
  }

  async function handleSave(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    setSaving(true)
    const changed: Record<string, string> = {}
    if (vulnApiUrl !== savedApi.url) changed.HERETIX_API_URL = vulnApiUrl
    if (vulnApiKey !== savedApi.key) changed.HERETIX_API_KEY = vulnApiKey
    const error = Object.keys(changed).length > 0 ? await saveSettings(changed) : ""
    setSaving(false)
    setSaveError(error)
    if (error) return
    setSavedApi({ url: vulnApiUrl, key: vulnApiKey })
    setSaved(true)
    setTimeout(() => setSaved(false), 2000)
  }

  async function handleSlackSave(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    setSlackSaving(true)
    const error = await saveSettings({
      SLACK_ENABLED: slackEnabled ? "true" : "false",
      SLACK_WEBHOOK_URL: slackWebhookUrl,
      SLACK_MIN_SEVERITY: slackMinSeverity,
      SLACK_COUNT_UNIT: slackCountUnit,
      SLACK_FILTER_TYPE: slackFilterType,
      SLACK_TAG_IDS: JSON.stringify(slackTagIds),
    })
    setSlackSaving(false)
    setSlackSaveError(error)
    if (error) return
    setSlackSaved(true)
    setTimeout(() => setSlackSaved(false), 2000)
  }

  async function handleSlackTest() {
    setSlackTesting(true)
    setSlackTestResult(null)
    try {
      const res = await fetch("/api/settings/slack-test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: slackWebhookUrl }),
      })
      const data = await res.json()
      setSlackTestResult(res.ok ? { ok: true, msg: "Message sent" } : { ok: false, msg: data.error ?? "Failed" })
    } catch {
      setSlackTestResult({ ok: false, msg: "Network error" })
    } finally {
      setSlackTesting(false)
    }
  }

  async function handleAiSave(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    setAiSaving(true)
    const error = await saveSettings({
      AI_ENABLED: aiEnabled ? "true" : "false",
      AI_API_KEY: aiApiKey,
      AI_MODEL: aiModel,
      AI_LANGUAGE: aiLanguage,
    })
    setAiSaving(false)
    setAiSaveError(error)
    if (error) return
    setAiSaved(true)
    setTimeout(() => setAiSaved(false), 2000)
  }

  async function handleAiTest() {
    setAiTesting(true)
    setAiTestResult(null)
    try {
      const res = await fetch("/api/settings/ai-test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ apiKey: aiApiKey, model: aiModel }),
      })
      const data = await res.json()
      setAiTestResult(res.ok ? { ok: true, msg: "Connected" } : { ok: false, msg: data.error ?? "Failed" })
    } catch {
      setAiTestResult({ ok: false, msg: "Network error" })
    } finally {
      setAiTesting(false)
    }
  }

  async function handleTest() {
    setTesting(true)
    setTestResult(null)
    try {
      const res = await fetch("/api/settings/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: vulnApiUrl, apiKey: vulnApiKey }),
      })
      const data = await res.json()
      if (res.ok) {
        setTestResult({ ok: true, msg: "Connected" })
      } else {
        setTestResult({ ok: false, msg: data.error ?? "Connection failed" })
      }
    } catch {
      setTestResult({ ok: false, msg: "Network error" })
    } finally {
      setTesting(false)
    }
  }

  async function handleSlaSave(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    setSlaSaving(true)
    setSlaError("")
    const res = await fetch("/api/settings/sla", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(slaConfig),
    }).catch(() => null)
    setSlaSaving(false)
    if (!res?.ok) {
      const data = await res?.json().catch(() => null)
      setSlaError(data?.error ?? "Failed to save")
      return
    }
    setSavedSlaMode(slaConfig.mode)
    setSlaSaved(true)
    setTimeout(() => setSlaSaved(false), 2000)
  }

  async function handleSlaRecalculate() {
    setSlaRecalculating(true)
    setSlaRecalcResult(null)
    try {
      const res = await fetch("/api/settings/sla/recalculate", { method: "POST" })
      if (res.ok) {
        const data = await res.json()
        setSlaRecalcResult(data)
      }
    } finally {
      setSlaRecalculating(false)
    }
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <Breadcrumb>
        <BreadcrumbList>
          <BreadcrumbItem>
            <BreadcrumbPage>Settings</BreadcrumbPage>
          </BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>
      <h1 className="text-2xl font-bold">Settings</h1>

      <Tabs defaultValue="api" className="w-full">
        <TabsList>
          <TabsTrigger value="api">Vulnerability API</TabsTrigger>
          <TabsTrigger value="notifications">Notifications</TabsTrigger>
          <TabsTrigger value="ai">AI</TabsTrigger>
          <TabsTrigger value="sla">SLA</TabsTrigger>
          <TabsTrigger value="data">Data retention</TabsTrigger>
          <TabsTrigger value="access-tokens">Access Tokens</TabsTrigger>
          <TabsTrigger value="about">About</TabsTrigger>
        </TabsList>

        <TabsContent value="api" className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Vulnerability API</CardTitle>
          <CardDescription>
            Connection settings for the heretix-api backend.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSave} className="space-y-4">
            <div className="space-y-2">
              <label htmlFor="heretix-api-url" className="text-sm font-medium">API URL</label>
              <Input
                id="heretix-api-url"
                value={vulnApiUrl}
                onChange={(e) => setVulnApiUrl(e.target.value)}
                placeholder="http://localhost:5000"
              />
            </div>
            <div className="space-y-2">
              <label htmlFor="heretix-api-key" className="text-sm font-medium">API Key</label>
              <Input
                id="heretix-api-key"
                type="password"
                value={vulnApiKey}
                onChange={(e) => setVulnApiKey(e.target.value)}
                placeholder={apiKeyInEnv ? "Set in the environment (HERETIX_API_KEY)" : "heretix-api's API_KEY"}
              />
            </div>

            <div className="flex items-center gap-3">
              <Button type="submit" disabled={saving || saved}>
                {saved ? "Saved" : saving ? "Saving..." : "Save"}
              </Button>
              <Button type="button" variant="outline" onClick={handleTest} disabled={testing}>
                {testing ? "Testing..." : "Test Connection"}
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={() => window.open(`${vulnApiUrl.replace(/\/+$/, "")}/dashboard`, "_blank", "noopener,noreferrer")}
                disabled={!vulnApiUrl.trim()}
              >
                Open Dashboard <ExternalLink className="ml-1 h-4 w-4" />
              </Button>
            </div>

            {saveError && <p className="text-sm text-destructive">{saveError}</p>}
            {testResult && (
              <p className={`text-sm ${testResult.ok ? "text-green-600" : "text-destructive"}`}>
                {testResult.msg}
              </p>
            )}
          </form>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Automatic Scans</CardTitle>
          <CardDescription>
            Pause the scheduled scan of every asset and the scan after an import or a new package, while heretix-api is being restored or loaded again.
            An incomplete heretix-api makes alerts look gone, and a scan would start closing them.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm">
            {scansPaused
              ? <span className="font-medium text-amber-700 dark:text-amber-400">Paused. Scans started by hand (Run Scan, Rescan All) still run.</span>
              : <span>Running on schedule.</span>}
          </p>
          <Button type="button" variant={scansPaused ? "default" : "outline"} onClick={toggleScansPaused} disabled={pauseSaving}>
            {pauseSaving ? "Saving..." : scansPaused ? "Resume Automatic Scans" : "Pause Automatic Scans"}
          </Button>
          {pauseError && <p className="text-sm text-destructive">{pauseError}</p>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Inactive Kernels</CardTitle>
          <CardDescription>
            A host keeps its previous kernels after an update, and only the one it booted runs. Leave the others out of scans, so a
            kernel CVE is not raised once per installed kernel. Their alerts are resolved by the next scan and come back when the host
            boots that kernel again. Needs heretix-cli to report which kernel runs (0.8.0 or later); without it nothing is left out.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm">
            {excludeInactiveKernels
              ? <span>Left out of scans. They show as Inactive kernel on the asset&apos;s Packages tab.</span>
              : <span className="font-medium text-amber-700 dark:text-amber-400">Scanned like any other package.</span>}
          </p>
          <Button type="button" variant="outline" onClick={toggleExcludeInactiveKernels} disabled={kernelSaving}>
            {kernelSaving ? "Saving..." : excludeInactiveKernels ? "Scan Inactive Kernels" : "Leave Inactive Kernels Out"}
          </Button>
          {kernelError && <p className="text-sm text-destructive">{kernelError}</p>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Unfixed Findings</CardTitle>
          <CardDescription>
            Leave out findings that have no fixed version and that the vendor has deferred, will not fix, or no longer supports.
            Findings on CISA KEV or rated Critical or High by the vendor are always kept. Their open alerts are resolved by the next
            scan and come back if the setting is switched off or the vendor&apos;s status changes. Needs heretix-api 0.11.0 or later.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm">
            {excludeUnfixed
              ? <span className="font-medium text-amber-700 dark:text-amber-400">Left out of scans. Each asset page shows how many.</span>
              : <span>Shown like any other finding.</span>}
          </p>
          <Button type="button" variant="outline" onClick={toggleExcludeUnfixed} disabled={unfixedSaving}>
            {unfixedSaving ? "Saving..." : excludeUnfixed ? "Show Unfixed Findings" : "Leave Unfixed Findings Out"}
          </Button>
          {unfixedError && <p className="text-sm text-destructive">{unfixedError}</p>}
        </CardContent>
      </Card>
        </TabsContent>

        <TabsContent value="notifications" className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Slack Notifications</CardTitle>
          <CardDescription>
            Send alerts to a Slack channel via Incoming Webhook.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSlackSave} className="space-y-4">
            <div className="flex items-center gap-3">
              <input
                id="slack-enabled"
                type="checkbox"
                checked={slackEnabled}
                onChange={(e) => setSlackEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-gray-300 accent-black"
              />
              <label htmlFor="slack-enabled" className="text-sm font-medium">Enable Slack Notifications</label>
            </div>

            {slackEnabled && (
              <div className="space-y-4 pl-7">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Webhook URL</label>
                  <Input
                    value={slackWebhookUrl}
                    onChange={(e) => setSlackWebhookUrl(e.target.value)}
                    placeholder="https://hooks.slack.com/services/..."
                    className="w-full"
                  />
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Minimum Severity</label>
                  <Select value={slackMinSeverity} onValueChange={(v) => { if (v) setSlackMinSeverity(v) }}>
                    <SelectTrigger className="w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
                        <SelectItem key={s} value={s}>{s}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">Only notify for alerts at or above this severity. KEV alerts always notify, and so do updates applied by heretix-cli, hosts that stopped reporting and tokens about to expire.</p>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Count Alerts By</label>
                  <Select value={slackCountUnit} onValueChange={(v) => { if (v) setSlackCountUnit(v) }}>
                    <SelectTrigger className="w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="binary">Binary package</SelectItem>
                      <SelectItem value="source">Source package</SelectItem>
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">
                    Binary counts and lists every alert. Source counts one per source package, version and vulnerability, and lists it once with the number of its binary packages, so a kernel CVE is one line instead of seven. Applies to every Slack notification; the Source / Binary switch on the console&apos;s screens is a separate choice, kept per browser.
                  </p>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Target Assets</label>
                  <div className="flex flex-col gap-2">
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="radio"
                        className="accent-black"
                        name="slack-filter"
                        value="all"
                        checked={slackFilterType === "all"}
                        onChange={() => setSlackFilterType("all")}
                      />
                      All assets
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="radio"
                        className="accent-black"
                        name="slack-filter"
                        value="tag"
                        checked={slackFilterType === "tag"}
                        onChange={() => setSlackFilterType("tag")}
                      />
                      Specific tags
                    </label>
                  </div>
                  {slackFilterType === "tag" && (
                    <div className="space-y-2">
                      <div className="flex flex-wrap gap-1">
                        {slackTagIds.map((id) => {
                          const tag = assetTags.find((t) => t.id === id)
                          if (!tag) return null
                          return (
                            <Badge key={id} variant="outline" className="flex items-center gap-1 text-xs">
                              {tag.name}
                              <button
                                type="button"
                                onClick={() => setSlackTagIds((prev) => prev.filter((x) => x !== id))}
                                className="ml-1 text-muted-foreground hover:text-foreground"
                              >
                                ×
                              </button>
                            </Badge>
                          )
                        })}
                      </div>
                      <Select
                        value=""
                        onValueChange={(v) => { if (v && !slackTagIds.includes(v)) setSlackTagIds((prev) => [...prev, v]) }}
                      >
                        <SelectTrigger className="w-48">
                          <SelectValue placeholder="Add tag..." />
                        </SelectTrigger>
                        <SelectContent>
                          {assetTags
                            .filter((t) => !slackTagIds.includes(t.id))
                            .map((t) => (
                              <SelectItem key={t.id} value={t.id}>{t.name}</SelectItem>
                            ))}
                        </SelectContent>
                      </Select>
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="flex items-center gap-3">
              <Button type="submit" disabled={slackSaving || slackSaved}>
                {slackSaved ? "Saved" : slackSaving ? "Saving..." : "Save"}
              </Button>
              {slackEnabled && slackWebhookUrl && (
                <Button type="button" variant="outline" onClick={handleSlackTest} disabled={slackTesting}>
                  {slackTesting ? "Sending..." : "Test"}
                </Button>
              )}
            </div>

            {slackSaveError && <p className="text-sm text-destructive">{slackSaveError}</p>}
            {slackTestResult && (
              <p className={`text-sm ${slackTestResult.ok ? "text-green-600" : "text-destructive"}`}>
                {slackTestResult.msg}
              </p>
            )}
          </form>
        </CardContent>
      </Card>
        </TabsContent>

        <TabsContent value="ai" className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>AI Assistant (Beta)</CardTitle>
          <CardDescription>
            Lets users chat with an AI about individual alerts (vulnerability explanation, past handling history). Currently supports Anthropic (Claude) only.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleAiSave} className="space-y-4">
            <div className="flex items-center gap-3">
              <input
                id="ai-enabled"
                type="checkbox"
                checked={aiEnabled}
                onChange={(e) => setAiEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-gray-300 accent-black"
              />
              <label htmlFor="ai-enabled" className="text-sm font-medium">Enable AI Assistant</label>
            </div>

            {aiEnabled && (
              <div className="space-y-4 pl-7">
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Provider</label>
                  <Input value="Anthropic (Claude)" disabled className="max-w-sm" />
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">API Key</label>
                  <Input
                    type="password"
                    value={aiApiKey}
                    onChange={(e) => setAiApiKey(e.target.value)}
                    placeholder="sk-ant-..."
                    className="max-w-sm"
                  />
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Model</label>
                  <Select
                    value={aiModelCustom ? "custom" : aiModel || DEFAULT_AI_MODEL}
                    onValueChange={(v) => {
                      if (!v) return
                      if (v === "custom") { setAiModelCustom(true); return }
                      setAiModelCustom(false)
                      setAiModel(v)
                    }}
                  >
                    <SelectTrigger className="w-72">
                      <SelectValue>
                        {(v: string) => v === "custom" ? "Other (enter a model ID)" : AI_MODELS.find((m) => m.id === v)?.label ?? v}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectContent>
                      {AI_MODELS.map((m) => (
                        <SelectItem key={m.id} value={m.id}>{m.label} ({m.note})</SelectItem>
                      ))}
                      <SelectItem value="custom">Other (enter a model ID)</SelectItem>
                    </SelectContent>
                  </Select>
                  {aiModelCustom && (
                    <Input
                      value={aiModel}
                      onChange={(e) => setAiModel(e.target.value)}
                      placeholder="claude-..."
                      className="max-w-sm"
                    />
                  )}
                  <p className="text-xs text-muted-foreground">A smaller model costs less per question. Test Connection checks the model you choose.</p>
                </div>
                <details className="max-w-2xl rounded-md border p-3 text-xs text-muted-foreground">
                  <summary className="cursor-pointer text-sm font-medium text-foreground">What is sent to the AI</summary>
                  <div className="mt-3 space-y-3">
                    <p>Each alert has its own chat. Nothing is sent until someone confirms the first analysis or asks a question. A request sends the instructions below, the alert&apos;s data, and the whole conversation so far to the Anthropic API.</p>
                    <div className="space-y-1">
                      <p className="font-medium text-foreground">Instructions</p>
                      <p className="whitespace-pre-wrap rounded bg-muted p-2">{AI_PROMPT_INTRO}</p>
                      <p className="whitespace-pre-wrap rounded bg-muted p-2">{AI_PROMPT_TASK}</p>
                    </div>
                    <div className="space-y-1">
                      <p className="font-medium text-foreground">Data about the alert</p>
                      <ul className="list-disc space-y-0.5 pl-4">
                        {AI_PROMPT_DATA.map((d) => <li key={d}>{d}</li>)}
                      </ul>
                    </div>
                    <p>The reply language below is added as one more sentence. The prompt cannot be edited here.</p>
                  </div>
                </details>
                <div className="space-y-2">
                  <label className="block text-sm font-medium">Reply language</label>
                  <Select value={aiLanguage || "auto"} onValueChange={(v) => { if (v) setAiLanguage(v === "auto" ? "" : v) }}>
                    <SelectTrigger className="w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">Auto</SelectItem>
                      {AI_LANGUAGES.map((l) => (
                        <SelectItem key={l} value={l}>{AI_LANGUAGE_LABELS[l]}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">The language of AI Insight replies, including the first analysis. Auto follows the language of the question.</p>
                </div>
              </div>
            )}

            <div className="flex items-center gap-3">
              <Button type="submit" disabled={aiSaving || aiSaved}>
                {aiSaved ? "Saved" : aiSaving ? "Saving..." : "Save"}
              </Button>
              {aiEnabled && aiApiKey && (
                <Button type="button" variant="outline" onClick={handleAiTest} disabled={aiTesting}>
                  {aiTesting ? "Testing..." : "Test Connection"}
                </Button>
              )}
            </div>

            {aiSaveError && <p className="text-sm text-destructive">{aiSaveError}</p>}
            {aiTestResult && (
              <p className={`text-sm ${aiTestResult.ok ? "text-green-600" : "text-destructive"}`}>
                {aiTestResult.msg}
              </p>
            )}
          </form>
        </CardContent>
      </Card>
        </TabsContent>

        <TabsContent value="sla" className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>SLA Configuration</CardTitle>
          <CardDescription>
            Set Service Level Agreement timelines for vulnerability alerts, by severity or by CISA&apos;s BOD 26-04.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSlaSave} className="space-y-4">
            <div className="flex items-center gap-3">
              <input
                id="sla-enabled"
                type="checkbox"
                checked={slaConfig.slaEnabled}
                onChange={(e) => setSlaConfig({ ...slaConfig, slaEnabled: e.target.checked })}
                className="h-4 w-4 rounded border-gray-300 accent-black"
              />
              <label htmlFor="sla-enabled" className="text-sm font-medium">Enable SLA Tracking</label>
            </div>

            {slaConfig.slaEnabled && (
              <div className="space-y-4 pl-7">
                <fieldset className="space-y-2">
                  <legend className="text-sm font-medium">Due dates follow</legend>
                  {([
                    ["severity", "Severity", "The periods set below, per severity and for KEV."],
                    ["bod_26_04", "BOD 26-04", "CISA's fixed timelines, from exposure, KEV, and CISA's assessment of the CVE."],
                  ] as const).map(([mode, label, hint]) => (
                    <label key={mode} className="flex items-start gap-2 text-sm">
                      <input
                        type="radio"
                        name="sla-mode"
                        checked={slaConfig.mode === mode}
                        onChange={() => setSlaConfig({ ...slaConfig, mode })}
                        className="mt-0.5 h-4 w-4 accent-black"
                      />
                      <span><span className="font-medium">{label}</span> <span className="text-muted-foreground">{hint}</span></span>
                    </label>
                  ))}
                </fieldset>
                {slaConfig.mode === "bod_26_04" && <BodSettings />}
                {slaConfig.mode === "severity" && (<>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Critical (CVSS 9.0-10)</label>
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        min="1"
                        value={slaConfig.slaCriticalHours}
                        onChange={(e) => setSlaConfig({ ...slaConfig, slaCriticalHours: Math.max(1, parseInt(e.target.value) || 1) })}
                        className="w-20"
                      />
                      <span className="text-sm text-muted-foreground">hours</span>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">High (CVSS 7.0-8.9)</label>
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        min="1"
                        value={slaConfig.slaHighHours}
                        onChange={(e) => setSlaConfig({ ...slaConfig, slaHighHours: Math.max(1, parseInt(e.target.value) || 1) })}
                        className="w-20"
                      />
                      <span className="text-sm text-muted-foreground">hours</span>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Medium (CVSS 4.0-6.9)</label>
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        min="1"
                        value={slaConfig.slaMediumDays}
                        onChange={(e) => setSlaConfig({ ...slaConfig, slaMediumDays: Math.max(1, parseInt(e.target.value) || 1) })}
                        className="w-20"
                      />
                      <span className="text-sm text-muted-foreground">days</span>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Low (CVSS 0.1-3.9)</label>
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        min="1"
                        value={slaConfig.slaLowDays}
                        onChange={(e) => setSlaConfig({ ...slaConfig, slaLowDays: Math.max(1, parseInt(e.target.value) || 1) })}
                        className="w-20"
                      />
                      <span className="text-sm text-muted-foreground">days</span>
                    </div>
                  </div>
                </div>
                <div className="space-y-2 pt-2">
                  <label className="text-sm font-medium">KEV (Known Exploited Vulnerabilities)</label>
                  <div className="flex items-center gap-2">
                    <Input
                      type="number"
                      min="1"
                      value={slaConfig.kevSlaHours}
                      onChange={(e) => setSlaConfig({ ...slaConfig, kevSlaHours: Math.max(1, parseInt(e.target.value) || 1) })}
                      className="w-20"
                    />
                    <span className="text-sm text-muted-foreground">hours (any severity), from detection or from when the CVE is found to have joined KEV</span>
                  </div>
                </div>
                </>)}
                <div className="space-y-2 pt-2">
                  <label className="text-sm font-medium">Target: resolved by the due date</label>
                  <div className="flex items-center gap-2">
                    <Input
                      type="number"
                      min="1"
                      max="100"
                      value={slaConfig.onTimeTargetPercent}
                      onChange={(e) => setSlaConfig({ ...slaConfig, onTimeTargetPercent: Math.min(100, Math.max(1, parseInt(e.target.value) || 1)) })}
                      className="w-20"
                    />
                    <span className="text-sm text-muted-foreground">% of findings (the executive report judges against it)</span>
                  </div>
                </div>
              </div>
            )}

            <div className="flex items-center gap-3 pt-4">
              <Button type="submit" disabled={slaSaving || slaSaved}>
                {slaSaved ? "Saved" : slaSaving ? (slaConfig.mode !== savedSlaMode ? "Recalculating due dates..." : "Saving...") : "Save"}
              </Button>
              <Button type="button" variant="outline" onClick={handleSlaRecalculate} disabled={slaRecalculating}>
                {slaRecalculating ? "Recalculating..." : "Recalculate Due Dates"}
              </Button>
            </div>
            {slaRecalcResult && (
              <p className="text-sm text-muted-foreground">
                Changed the due date of {slaRecalcResult.updated} of {slaRecalcResult.total} open/in-progress alerts.
              </p>
            )}
            {slaError && <p className="text-sm text-destructive">{slaError}</p>}
          </form>
        </CardContent>
      </Card>
        </TabsContent>

        <TabsContent value="data" className="space-y-6">
          <RetentionTab />
        </TabsContent>

        <TabsContent value="access-tokens" className="space-y-6">
          <ApiTokensTab />
        </TabsContent>

        <TabsContent value="about" className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>About</CardTitle>
        </CardHeader>
        <CardContent className="text-muted-foreground space-y-1">
          <p className="mb-3 text-base">heretix-management <span className="text-base">v{process.env.NEXT_PUBLIC_VERSION}</span></p>
          <p className="text-xs">
            <a href="https://titeee.github.io/heretix-web/" target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline dark:text-blue-400">
              https://titeee.github.io/heretix-web/
            </a>
          </p>
          <p className="text-xs">Powered by heretix-cli + heretix-api</p>
          <p className="text-xs">Licensed under the Apache License 2.0</p>
        </CardContent>
      </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}

/** CISA's table as it stands, and what heretix-management takes each of its facts from. */
function BodSettings() {
  const yesNo = (v: boolean) => (v ? "Yes" : "No")
  return (
    <div className="space-y-3 text-sm">
      <ul className="list-disc space-y-1 pl-5 text-muted-foreground">
        <li>Exposed: assets with the <Link href="/tags" className="underline">Internet Facing</Link> tag. Every other asset counts as not exposed, so tag the ones that are.</li>
        <li>Automatable and Technical Impact: CISA&apos;s assessment. A CVE it has not assessed counts as not automatable with total impact, as the directive says.</li>
        <li>Days count from detection or from the day CISA added the CVE to KEV, whichever is earlier, so an alert can be overdue as soon as it is raised.</li>
      </ul>
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b text-left">
              {["Exposed", "KEV", "Automatable", "Technical Impact", "Fix within"].map((h) => <th key={h} className="py-1 pr-3 font-medium">{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {BOD_TABLE.map((r) => (
              <tr key={`${r.exposed}${r.kev}${r.automatable}${r.total}`} className="border-b">
                <td className="py-1 pr-3">{yesNo(r.exposed)}</td>
                <td className="py-1 pr-3">{yesNo(r.kev)}</td>
                <td className="py-1 pr-3">{yesNo(r.automatable)}</td>
                <td className="py-1 pr-3">{r.total ? "Total" : "Partial"}</td>
                <td className="py-1 pr-3">{BOD_TIMELINES[r.timeline].label}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
