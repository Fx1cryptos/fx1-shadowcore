import { NextResponse } from "next/server"
import { z } from "zod"

const schema = z.object({ email: z.string().email().max(254), authorized: z.literal(true) })
export async function POST(request: Request) {
  const parsed = schema.safeParse(await request.json().catch(() => null))
  if (!parsed.success) return NextResponse.json({ error: "A valid email and authorization are required." }, { status: 400 })
  const { email } = parsed.data
  const [, domain] = email.toLowerCase().split("@")
  const disposable = ["mailinator.com", "tempmail.com", "10minutemail.com"].includes(domain)
  const common = ["gmail.com", "outlook.com", "icloud.com", "yahoo.com"].includes(domain)
  const riskLevel = disposable ? "high" : domain === "gmail.com" || domain === "outlook.com" ? "medium" : "low"
  return NextResponse.json({
    email: email.replace(/(.{2}).*(@.*)/, "$1••••$2"),
    riskLevel,
    linkedAccounts: common ? [{ service: "Public provider", status: "Observed", detail: "Provider domain match only" }] : [],
    breachSummary: { exposed: false, count: 0, note: "No credential material is collected or displayed by this local assessment." },
    summaryBullets: [
      `Domain ${domain} uses a ${common ? "consumer" : "custom or uncommon"} mail provider.`,
      disposable ? "Disposable mail indicators require additional review." : "No disposable-mail indicator detected.",
      "This result is an initial triage signal, not proof of account ownership or compromise.",
    ],
    recommendedActions: ["Confirm scope and ownership with the target owner.", "Enable MFA and rotate reused passwords if exposure is confirmed.", "Validate findings with an approved breach intelligence provider."],
    metadata: { provider: process.env.EMAIL_OSINT_API_KEY ? "configured-provider-ready" : "local-fallback", checkedAt: new Date().toISOString() },
  })
}
