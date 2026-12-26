import { redirect } from "next/navigation"
import { auth } from "@/lib/auth"
import { listSoftwarePage, softwareFilterOptions } from "@/lib/software-list"
import { parseSoftwareQuery } from "@/lib/software-query"
import { SoftwareTable } from "./software-table"

type SearchParams = Record<string, string | string[] | undefined>

export default async function SoftwarePage({ searchParams }: { searchParams: Promise<SearchParams> }) {
  const session = await auth()
  if (!session) redirect("/login")

  const query = parseSoftwareQuery(await searchParams)
  const [list, options] = await Promise.all([listSoftwarePage(query), softwareFilterOptions()])

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">Software</h1>
      <p className="text-sm text-muted-foreground">
        Packages and installed programs of every asset, as last collected, with their open alerts.{" "}
        <strong className="font-semibold text-foreground">No alerts does not mean not vulnerable</strong>: a new vulnerability
        may not be in the data yet, and installed programs are not checked.
      </p>
      <SoftwareTable rows={list.rows} total={list.total} assetCount={list.assets} page={list.page} query={query} options={options} />
    </div>
  )
}
