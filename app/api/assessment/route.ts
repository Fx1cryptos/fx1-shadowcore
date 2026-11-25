import { boundedJson } from "../../../lib/intelligence/http.ts"
import { saveRecord } from "../../../lib/intelligence/storage.ts"
import { authorized, operatorKey } from "../../../lib/intelligence/session.ts"
import { createAssessmentReport } from "../../../lib/assessment/report.ts"

export const runtime = "nodejs"

function response(body: unknown, status: number) {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } })
}

export async function POST(request: Request) {
  const key = operatorKey()
  if (!key) return response({ error: "Operator access needs configuration." }, 503)
  if (!authorized(request, key)) return response({ error: "Sign in to review assessment evidence." }, 401)
  if (request.headers.get("x-fx1-request") !== "1" ||
      ![null, "same-origin", "none"].includes(request.headers.get("sec-fetch-site"))) {
    return response({ error: "Cross-origin requests are not supported." }, 403)
  }
  const payload = await boundedJson(request.body, 65_536).catch(() => null)
  const report = createAssessmentReport(payload)
  if (!report) return response({ error: "Invalid evidence. Check the UUID references, review authorization, size and timestamps." }, 400)
  const requestedArchive = typeof payload === "object" && payload !== null && "archive" in payload && payload.archive === true
  const storage = requestedArchive ? await saveRecord({ kind: "assessment-review", report }) : undefined
  return response({ report, storage }, 200)
}
