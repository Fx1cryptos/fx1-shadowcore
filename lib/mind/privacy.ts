import { z } from "zod"

export const privacySchema = z.enum(["public", "internal", "restricted", "unknown"])
export type Privacy = z.infer<typeof privacySchema>

// Discard the whole field when there's a match. Keeping pieces of the field
// risks retaining multiline or quoted secrets. This is not a general DLP tool.
const sensitiveText = [
  /\b(?:[\w-]*(?:pass(?:word|phrase|wd)|api[_ -]?key|token|secret|credential|private[_ -]?key|seed[_ -]?phrase)|mnemonic|authorization|(?:set-)?cookie|session(?:[_ -]?id)?|(?:auth|verification|one[_ -]?time)[_ -]?code|otp|pin|ssn|(?:full|legal)[_ -]name|(?:home|street)[_ -]address|date[_ -]of[_ -]birth|passport|(?:credit[_ -])?card[_ -]number|medical[_ -]record|phone[_ -]number)\s*["']?\s*[:=]/i,
  /\b(?:bearer|basic)\s+\S+|\beyJ[\w-]+\.[\w-]+\.[\w-]+|-----BEGIN [^-\r\n]*PRIVATE KEY/i,
  /[a-z][a-z\d+.-]*:\/\/[^\s/@]+@/i,
  /[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b\d{3}-\d{2}-\d{4}\b|\+?\d[\d ().-]{7,}\d/i,
]

export type Redaction =
  | { readonly status: "blocked" }
  | { readonly status: "redacted"; readonly text: "[REDACTED]" }
  | { readonly status: "unchanged"; readonly text: string }

/** Local-only check on a bounded field from an explicitly classified text source. */
export function redactText(input: unknown, privacy: unknown): Redaction {
  if ((privacy !== "public" && privacy !== "internal") || typeof input !== "string" ||
      input.length > 4096 || /[\p{Cf}\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(input)) {
    return { status: "blocked" }
  }
  return sensitiveText.some((pattern) => pattern.test(input))
    ? { status: "redacted", text: "[REDACTED]" }
    : { status: "unchanged", text: input }
}

/** No policy, redaction result or classification enables provider egress in Mind. */
export function externalTransferDecision(): { readonly allowed: false; readonly reason: "disabled" } {
  return { allowed: false, reason: "disabled" }
}
