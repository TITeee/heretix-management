"use client"

import { TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { UrlTabs } from "@/components/ui/url-tabs"

export const DASHBOARD_TABS = ["overview", "critical-packages"] as const

export function DashboardTabs({
  overviewContent,
  tagsContent,
  initialTab = "overview",
}: {
  overviewContent: React.ReactNode
  tagsContent: React.ReactNode
  /** The tab the address names (?tab=), checked by the page. */
  initialTab?: string
}) {
  return (
    <UrlTabs defaultValue={initialTab} values={DASHBOARD_TABS} firstValue="overview">
      <TabsList>
        <TabsTrigger value="overview">Overview</TabsTrigger>
        <TabsTrigger value="critical-packages">Tags</TabsTrigger>
      </TabsList>
      <TabsContent value="overview" className="space-y-6 mt-4">
        {overviewContent}
      </TabsContent>
      <TabsContent value="critical-packages" className="mt-4 space-y-4">
        {tagsContent}
      </TabsContent>
    </UrlTabs>
  )
}
