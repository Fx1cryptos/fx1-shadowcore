import { randomUUID } from "node:crypto"
import { lstat, realpath, writeFile } from "node:fs/promises"
import { isAbsolute, join, resolve } from "node:path"
import type { Evidence, ProviderStatus } from "./catalog.ts"
import type { createAssessmentReport } from "../assessment/report.ts"

type RecordToSave = { kind: "check"; provider: ProviderStatus } | { kind: "evidence"; evidence: Evidence }
  | { kind: "assessment-review"; report: NonNullable<ReturnType<typeof createAssessmentReport>> }

export async function saveRecord(record: RecordToSave, path = process.env.FX1_INTELLIGENCE_DATA_DIR?.trim()) {
  if (!path) return "not_configured" as const
  try {
    if (!isAbsolute(path)) return "failed" as const
    const directory = resolve(path)
    const stat = await lstat(directory)
    if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700 ||
        stat.uid !== process.getuid?.() || await realpath(directory) !== directory) return "failed" as const
    const filename = `${record.kind}-${randomUUID()}.json`
    await writeFile(join(directory, filename), JSON.stringify({ version: 1, ...record }) + "\n", { flag: "wx", mode: 0o600 })
    return "saved" as const
  } catch {
    return "failed" as const
  }
}
