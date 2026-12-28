import { toast } from "sonner"

/** A failure the page has no better place for. */
export function toastError(message: string) {
  toast.error(message, { style: { background: "#e11d48", color: "#fff", border: "none" } })
}
