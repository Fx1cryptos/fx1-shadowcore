// The only shipped adapter is offline. A future approved runtime must not be
// selected from a request parameter, and must never accept shell commands.
type IsoTimestamp = string
type TaskId = string

export type ReaHealth = {
  installation: "not_verified" | "verified"
  version: string | null
  connection: "disabled" | "disconnected" | "connected"
  checkedAt: IsoTimestamp | null
}

export type ReaCapability = "review_approved_evidence"

export type ReaTask = {
  id: TaskId
  capability: ReaCapability
  state: "queued" | "running" | "completed" | "failed" | "cancelled"
  submittedAt: IsoTimestamp
}

export type ReaTaskResult = {
  taskId: TaskId
  findingIds: readonly string[]
  completedAt: IsoTimestamp
}

type Disabled = { readonly ok: false; readonly reason: "execution_disabled" }
type TaskReply<T> = Disabled | { readonly ok: true; readonly value: T }

export interface ReaAdapter {
  health(): Promise<ReaHealth>
  capabilities(): Promise<readonly ReaCapability[]>
  recentTasks(): Promise<readonly ReaTask[]>
  submit(input: { capability: ReaCapability; approvedEvidenceId: string }): Promise<TaskReply<ReaTask>>
  status(taskId: TaskId): Promise<TaskReply<ReaTask>>
  cancel(taskId: TaskId): Promise<TaskReply<ReaTask>>
  result(taskId: TaskId): Promise<TaskReply<ReaTaskResult>>
}

const disabled = async (): Promise<Disabled> => ({ ok: false, reason: "execution_disabled" })

export const offlineReaAdapter: ReaAdapter = {
  health: async () => ({ installation: "not_verified", version: null, connection: "disabled", checkedAt: null }),
  capabilities: async () => [],
  recentTasks: async () => [],
  submit: disabled,
  status: disabled,
  cancel: disabled,
  result: disabled,
}

export async function getReaDashboard(adapter: ReaAdapter = offlineReaAdapter) {
  const health = await adapter.health()
  // Avoid task/capability calls when availability has not been confirmed.
  if (health.installation !== "verified" || health.connection !== "connected") {
    return { health, capabilities: [], recentTasks: [] }
  }
  const [capabilities, recentTasks] = await Promise.all([adapter.capabilities(), adapter.recentTasks()])
  return { health, capabilities, recentTasks }
}
