"use client"

import { myTeamsHref } from "@/lib/my-teams"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { useState, useEffect } from "react"
import {
  LayoutDashboard,
  Server,
  Bell,
  Search,
  Settings,
  Tag,
  Users,
  UsersRound,
  ClipboardList,
  FileChartColumn,
} from "lucide-react"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
} from "@/components/ui/sidebar"

const navItems = [
  { href: "/",       label: "Dashboard",           icon: LayoutDashboard },
  { href: "/assets", label: "Assets",               icon: Server },
  { href: "/tags",   label: "Tags",                 icon: Tag },
  { href: "/alerts", label: "Alerts",               icon: Bell },
  { href: "/search", label: "Vulnerability Search", icon: Search },
  { href: "/reports", label: "Reports",             icon: FileChartColumn },
]

export function AppSidebar({ userRole, teamIds = [] }: { userRole?: string; teamIds?: string[] }) {
  const pathname = usePathname()
  const [mounted, setMounted] = useState(false)
  useEffect(() => setMounted(true), [])

  const isAdmin = userRole === "admin"

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <div className="flex h-14 items-center gap-2 overflow-hidden group-data-[collapsible=icon]:justify-center">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/heretix_icon.png" alt="heretix" width={28} height={28} className="shrink-0" />
          <span className="group-data-[collapsible=icon]:hidden text-2xl font-bold tracking-tight">heretix</span>
        </div>
      </SidebarHeader>

      <SidebarContent>
        <SidebarMenu className="group-data-[collapsible=icon]:items-center">
          {navItems.map(({ href, label, icon: Icon }) => (
            <SidebarMenuItem key={href}>
              <SidebarMenuButton
                // A user in a team opens the Alerts and Assets lists on their teams (lib/my-teams.ts).
                render={<Link href={href === "/alerts" || href === "/assets" ? myTeamsHref(href, teamIds) : href} />}
                isActive={pathname === href || (href !== "/" && pathname.startsWith(href))}
                tooltip={mounted ? label : undefined}
              >
                <Icon />
                <span>{label}</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          ))}
          {isAdmin && (
            <SidebarMenuItem>
              <SidebarMenuButton
                render={<Link href="/users" />}
                isActive={pathname.startsWith("/users")}
                tooltip={mounted ? "Users" : undefined}
              >
                <Users />
                <span>Users</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )}
          {isAdmin && (
            <SidebarMenuItem>
              <SidebarMenuButton
                render={<Link href="/teams" />}
                isActive={pathname.startsWith("/teams")}
                tooltip={mounted ? "Teams" : undefined}
              >
                <UsersRound />
                <span>Teams</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )}
          {isAdmin && (
            <SidebarMenuItem>
              <SidebarMenuButton
                render={<Link href="/audit" />}
                isActive={pathname.startsWith("/audit")}
                tooltip={mounted ? "Audit Log" : undefined}
              >
                <ClipboardList />
                <span>Audit Log</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )}
        </SidebarMenu>
      </SidebarContent>

      <SidebarFooter>
        <SidebarMenu className="group-data-[collapsible=icon]:items-center">
          {isAdmin && (
            <SidebarMenuItem>
              <SidebarMenuButton
                render={<Link href="/settings" />}
                isActive={pathname.startsWith("/settings")}
                tooltip={mounted ? "Settings" : undefined}
              >
                <Settings />
                <span>Settings</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )}
        </SidebarMenu>
      </SidebarFooter>

      <SidebarRail />
    </Sidebar>
  )
}
