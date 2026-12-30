/**
 * Copies the whole value of a text field, and says whether it worked. Browsers have
 * navigator.clipboard only on HTTPS and localhost, so a console opened over plain HTTP falls back
 * to the older copy of the selection. The field keeps the selection: when both fail, Ctrl+C is
 * all that is left to press.
 */
export async function copyInput(input: HTMLInputElement): Promise<boolean> {
  input.focus()
  input.select()
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(input.value)
      return true
    }
  } catch {
    // Refused, by a browser policy for one: try the other way.
  }
  try {
    return document.execCommand("copy")
  } catch {
    return false
  }
}
