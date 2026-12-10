import { cookies } from "next/headers"
import { COUNT_UNIT_COOKIE, parseCountUnit, type CountUnit } from "@/lib/count-unit"

/** The unit the signed-in user counts alerts in (lib/count-unit.ts). */
export async function readCountUnit(): Promise<CountUnit> {
  return parseCountUnit((await cookies()).get(COUNT_UNIT_COOKIE)?.value)
}
