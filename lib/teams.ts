/** Checks shared by the teams routes: a team's name and the people put in it. */
export const TEAM_NAME_MAX = 60
export const TEAM_DESCRIPTION_MAX = 300

/** The name trimmed, or an error message. */
export function teamNameProblem(value: unknown): { name: string } | { error: string } {
  const name = typeof value === "string" ? value.trim() : ""
  if (!name) return { error: "name must not be empty" }
  if (name.length > TEAM_NAME_MAX) return { error: `name must be at most ${TEAM_NAME_MAX} characters` }
  return { name }
}

/** The description trimmed ("" and null clear it), or an error message. */
export function teamDescription(value: unknown): { description: string | null } | { error: string } {
  if (value === null || value === "") return { description: null }
  if (typeof value !== "string") return { error: "description must be text" }
  const description = value.trim()
  if (description.length > TEAM_DESCRIPTION_MAX) return { error: `description must be at most ${TEAM_DESCRIPTION_MAX} characters` }
  return { description: description || null }
}

/** A list of user ids without repeats, or an error message. */
export function memberIdList(value: unknown): { ids: string[] } | { error: string } {
  if (!Array.isArray(value) || !value.every((v) => typeof v === "string")) return { error: "memberIds must be a list of user ids" }
  return { ids: [...new Set<string>(value)] }
}
