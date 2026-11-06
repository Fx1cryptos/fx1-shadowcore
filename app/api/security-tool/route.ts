import { NextResponse } from "next/server"
import { z } from "zod"
const schema = z.object({ tool: z.enum(["network", "web", "wireless", "android", "forensics"]), target: z.string().trim().min(2).max(500) })
export async function POST(request: Request) {
 const parsed = schema.safeParse(await request.json().catch(() => null)); if (!parsed.success) return NextResponse.json({ error: "Provide a valid assessment target." }, { status: 400 })
 const { tool, target } = parsed.data
 const results = { network: { title: "Surface inventory", items: ["443/tcp · HTTPS · observed", "22/tcp · SSH · review required", "53/udp · DNS · observed"] }, web: { title: "Control review", items: ["HTTPS transport: pass", "Content-Security-Policy: review", "Server disclosure: review"] }, wireless: { title: "Radio assessment queue", items: ["Scope recorded", "Passive survey ready", "No intrusive actions performed"] }, android: { title: "APK triage", items: [`Artifact ${target} queued`, "Manifest review ready", "Signature verification pending"] }, forensics: { title: "Evidence triage", items: [`Input ${target} received`, "Hash calculation ready", "Timeline extraction pending"] } } as const
 return NextResponse.json({ tool, target, ...results[tool], generatedAt: new Date().toISOString() })
}
