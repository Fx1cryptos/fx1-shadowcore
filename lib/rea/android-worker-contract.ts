import { z } from "zod"

const protocol = z.literal(1)
const timestamp = z.iso.datetime()
const release = z.string().max(64).regex(/^v?\d{1,8}(?:\.\d{1,8}){1,3}(?:[-+][A-Za-z0-9.]{1,24})?$/)
const capability = z.literal("review_approved_evidence")
const taskState = z.enum(["queued", "running", "completed", "failed", "cancelled"])

const reportedRea = z.discriminatedUnion("presence", [
  z.strictObject({ presence: z.literal("present"), version: release.nullable() }),
  z.strictObject({ presence: z.enum(["not_found", "not_checked"]), version: z.null() }),
])

const healthReport = z.strictObject({
  protocol,
  workerId: z.uuid(),
  observedAt: timestamp,
  runtime: z.strictObject({
    environment: z.enum(["termux", "kali_proot"]),
    machine: z.enum(["armv8l", "aarch64", "armv7l", "x86_64", "i686"]),
    userlandAbi: z.enum(["arm", "arm64", "ia32", "x64", "unknown"]),
    kernelVersion: release,
    nodeVersion: release.nullable(),
    pythonVersion: release.nullable(),
  }),
  rea: reportedRea,
  capabilities: z.array(capability).max(1),
}).refine(({ rea, capabilities }) => !capabilities.length || (rea.presence === "present" && rea.version !== null))

const taskSnapshot = z.strictObject({
  protocol,
  workerId: z.uuid(),
  taskId: z.uuid(),
  capability,
  state: taskState,
  submittedAt: timestamp,
  updatedAt: timestamp,
}).refine(({ submittedAt, updatedAt }) => Date.parse(updatedAt) >= Date.parse(submittedAt))

const taskResult = z.strictObject({
  protocol,
  workerId: z.uuid(),
  taskId: z.uuid(),
  completedAt: timestamp,
  findingIds: z.array(z.uuid()).max(100).refine((ids) => new Set(ids).size === ids.length),
})

type ExpectedTask = { workerId: string; taskId: string }
const freshnessMs = 120_000
const allowedFutureSkewMs = 30_000

/**
 * Decode mock/proposed wire data only. Matching an ID and format does not
 * authenticate a worker, verify a package, or mark an adapter connected.
 */
export function decodeAndroidHealthReport(input: unknown, expectedWorkerId: string, receivedAt: Date) {
  const report = healthReport.safeParse(input)
  if (!report.success || report.data.workerId !== expectedWorkerId) return undefined
  const received = receivedAt.getTime()
  const age = received - Date.parse(report.data.observedAt)
  if (!Number.isFinite(age) || age > freshnessMs || age < -allowedFutureSkewMs) return undefined

  return { verification: "unverified" as const, report: report.data }
}

export function decodeAndroidTaskSnapshot(input: unknown, expected: ExpectedTask) {
  const message = taskSnapshot.safeParse(input)
  if (message.success && message.data.workerId === expected.workerId && message.data.taskId === expected.taskId) {
    return message.data
  }
}

export function decodeAndroidTaskResult(
  input: unknown, expected: ExpectedTask, acceptedTask: ReturnType<typeof decodeAndroidTaskSnapshot>,
) {
  const message = taskResult.safeParse(input)
  if (!message.success || message.data.workerId !== expected.workerId || message.data.taskId !== expected.taskId ||
      acceptedTask?.state !== "completed" || acceptedTask.workerId !== expected.workerId ||
      acceptedTask.taskId !== expected.taskId ||
      Date.parse(message.data.completedAt) < Date.parse(acceptedTask.submittedAt) ||
      Date.parse(message.data.completedAt) > Date.parse(acceptedTask.updatedAt)) return undefined

  // Finding IDs are references only and confer no approval for AI ingestion.
  return message.data
}
