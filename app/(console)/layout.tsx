import { auth } from "@/lib/auth"
import { prisma } from "@/lib/db"
import { redirect } from "next/navigation"
import { AppSidebar } from "@/components/layout/sidebar"
import { Topbar } from "@/components/layout/topbar"
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar"
import Link from "next/link"
import { areAutoScansPaused } from "@/lib/scan-pause"
import { isDemoMode } from "@/lib/demo-mode"
import { AccessProvider } from "@/components/access/access-provider"

export default async function ConsoleLayout({
  children,
}: {
  children: React.ReactNode
}) {
  const session = await auth()
  if (!session) redirect("/login")

  const dbUser = await prisma.user.findUnique({
    where: { email: session.user.email },
    select: { role: true, teams: { select: { teamId: true } } },
  })
  const teamIds = dbUser?.teams.map((t) => t.teamId) ?? []
  const scansPaused = await areAutoScansPaused()

  return (
    <SidebarProvider>
      <AppSidebar userRole={dbUser?.role} teamIds={teamIds} />
      <SidebarInset>
        <Topbar
          userName={session.user?.name}
          userEmail={session.user?.email}
        />
        {isDemoMode() && (
          <div className="border-b border-sky-300 bg-sky-50 px-6 py-2 text-sm text-sky-900 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-200">
            This is a demo with sample data. Importing, scanning and package changes are turned off, and its
            vulnerability database holds only what the sample assets need. Triage, comments and exports work.
          </div>
        )}
        {dbUser?.role === "viewer" && (
          <div className="border-b border-slate-300 bg-slate-50 px-6 py-2 text-sm text-slate-800 dark:border-slate-700 dark:bg-slate-900/40 dark:text-slate-200">
            This account is read only. Changes are not available; ask an admin for the Operator role if you need to make them.
          </div>
        )}
        {scansPaused && !isDemoMode() && (
          <div className="border-b border-amber-400 bg-amber-50 px-6 py-2 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950/40 dark:text-amber-200">
            Automatic scans are paused: the scheduled scan and scans after an upload do not run. Scans started by hand still run.{" "}
            {dbUser?.role === "admin"
              ? <Link href="/settings" className="underline">Resume in Settings</Link>
              : "An admin can resume them in Settings."}
          </div>
        )}
        <main data-slot="console-main" className="flex-1 p-6">
          <AccessProvider role={dbUser?.role ?? ""} teamIds={teamIds}>{children}</AccessProvider>
        </main>
      </SidebarInset>
    </SidebarProvider>
  )
}
