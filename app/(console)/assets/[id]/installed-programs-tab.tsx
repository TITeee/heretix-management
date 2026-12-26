"use client"

import { useState } from "react"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"

export type InstalledProgramRow = { id: string; name: string; version: string; publisher: string | null; installedFor: string[] }

export function InstalledProgramsTab({ programs }: { programs: InstalledProgramRow[] }) {
  const [query, setQuery] = useState("")
  const q = query.trim().toLowerCase()
  const shown = q ? programs.filter((p) => [p.name, p.publisher ?? "", ...p.installedFor].some((v) => v.toLowerCase().includes(q))) : programs
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Programs registered in Windows when the asset was last collected. They are listed only and are{" "}
        <strong className="font-semibold text-foreground">not checked for vulnerabilities</strong>. Software copied without an
        installer is not included.
      </p>
      <div className="flex items-center gap-3">
        <Input
          className="max-w-sm"
          placeholder="Search by name, publisher or user"
          aria-label="Search installed programs"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <span className="text-sm text-muted-foreground">
          {q ? `${shown.length} of ${programs.length}` : programs.length} {programs.length === 1 ? "program" : "programs"}
        </span>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Version</TableHead>
            <TableHead>Publisher</TableHead>
            <TableHead>Installed for</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shown.map((p) => (
            <TableRow key={p.id}>
              <TableCell className="font-medium">{p.name}</TableCell>
              <TableCell className="font-mono text-sm">{p.version || <span className="font-sans text-muted-foreground">Not registered</span>}</TableCell>
              <TableCell>{p.publisher ?? <span className="text-muted-foreground">Not registered</span>}</TableCell>
              <TableCell>{p.installedFor.length > 0 ? p.installedFor.join(", ") : <span className="text-muted-foreground">Not recorded</span>}</TableCell>
            </TableRow>
          ))}
          {shown.length === 0 && (
            <TableRow><TableCell colSpan={4} className="text-muted-foreground">No program matches.</TableCell></TableRow>
          )}
        </TableBody>
      </Table>
    </div>
  )
}
