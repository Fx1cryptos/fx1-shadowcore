import { createHash } from "node:crypto"
import { createAdapters } from "./adapters.ts"
import { catalog } from "./catalog.ts"
import type { Connection, Evidence, Provider, ProviderStatus } from "./catalog.ts"
import { ProviderError } from "./http.ts"

type Failure = { connection: Connection; message: string; retryAfterSeconds?: number }
type State = Pick<ProviderStatus, "lastCheckedAt" | "lastSuccessAt" | "usage"> & {
  credentialId: string
  failure?: Failure
  running?: boolean
  nextRequestAt?: number
}

const providers = Object.keys(catalog) as Provider[]
const messages = {
  needs_configuration: "Set the missing server variable and restart the application.",
  unchecked: "Run a check to verify the connection.",
  connected: "The provider responded successfully to the health check.",
  authentication_failed: "The provider rejected authentication. Check the server credential.",
  access_denied: "The provider denied access. Check the credential, plan permissions, or verified domain scope.",
  rate_limited: "The provider rate limit was reached. Wait before retrying.",
  unavailable: "The provider request failed. Try again later.",
  timeout: "The provider did not respond within the time limit.",
  invalid_response: "The provider returned an unexpected response.",
} satisfies Record<Connection, string>

function failureOf(error: unknown): Failure {
  let connection: Connection = "unavailable"
  let retryAfterSeconds: number | undefined
  if (error instanceof ProviderError) {
    if (error.reason !== "http") connection = error.reason
    else if (error.status === 401) connection = "authentication_failed"
    else if (error.status === 403) connection = "access_denied"
    else if (error.status === 429) {
      connection = "rate_limited"
      retryAfterSeconds = error.retryAfter ?? 60
    }
  }
  return { connection, message: messages[connection], retryAfterSeconds }
}

export function createIntelligenceService(
  env: Record<string, string | undefined> = process.env,
  adapters = createAdapters(),
  now = Date.now,
) {
  const states = new Map<Provider, State>()

  function credential(provider: Provider) {
    const key = env[catalog[provider].key]?.trim()
    return key && /^[!-~]{1,512}$/.test(key) ? key : undefined
  }

  function stateFor(provider: Provider, key: string) {
    const credentialId = createHash("sha256").update(key).digest("hex")
    const existing = states.get(provider)
    if (existing?.credentialId === credentialId) return existing
    const state: State = { credentialId }
    states.set(provider, state)
    return state
  }

  function status(id: Provider): ProviderStatus {
    const key = credential(id)
    if (!key) {
      states.delete(id)
      return { id, configuration: "missing", connection: "needs_configuration", missing: [catalog[id].key], message: messages.needs_configuration }
    }
    const state = stateFor(id, key)
    const retryAfterSeconds = state.failure?.connection === "rate_limited"
      ? Math.max(0, Math.ceil(((state.nextRequestAt ?? 0) - now()) / 1000)) : undefined
    const connection = state.failure?.connection ?? (state.lastSuccessAt ? "connected" : "unchecked")
    return {
      id, configuration: "configured", connection, missing: [],
      lastCheckedAt: state.lastCheckedAt, lastSuccessAt: state.lastSuccessAt,
      retryAfterSeconds, usage: state.usage, message: messages[connection],
    }
  }

  type RunResult<T> = { value: T } | { failure: Failure }

  async function run<T>(provider: Provider, action: "check" | "lookup",
    perform: (key: string) => Promise<T>): Promise<RunResult<T> & { attempted?: true }> {
    const key = credential(provider)
    if (!key) return { failure: { connection: "needs_configuration", message: messages.needs_configuration } }
    const state = stateFor(provider, key)
    const wait = Math.ceil(((state.nextRequestAt ?? 0) - now()) / 1000)
    if (state.running || wait > 0) {
      return { failure: { connection: "rate_limited", retryAfterSeconds: Math.max(1, wait),
        message: state.failure?.connection === "rate_limited" ? messages.rate_limited : "A request was just made for this provider. Wait before retrying." } }
    }
    state.running = true
    try {
      return { value: await perform(key), attempted: true }
    } catch (error) {
      const failure = failureOf(error)
      if (action === "check" || failure.connection === "authentication_failed" || failure.connection === "rate_limited") {
        state.failure = failure
      }
      if (failure.retryAfterSeconds) state.nextRequestAt = now() + failure.retryAfterSeconds * 1000
      return { failure, attempted: true }
    } finally {
      state.running = false
      // Per process spacing for a single operator, with a longer interval for HIBP domain checks.
      state.nextRequestAt = Math.max(state.nextRequestAt ?? 0, now() + (provider === "hibp" && action === "lookup" ? 60_000 : 2_000))
      if (action === "check") state.lastCheckedAt = new Date(now()).toISOString()
    }
  }

  return {
    status,
    statuses: () => providers.map(status),
    async check(provider: Provider) {
      const result = await run(provider, "check", async (key) => {
        const health = await adapters[provider].health(key)
        const state = stateFor(provider, key)
        state.lastSuccessAt = new Date(now()).toISOString()
        state.failure = undefined
        state.usage = health.usage
      })
      return { status: status(provider), attempted: result.attempted, failure: "failure" in result ? result.failure : undefined }
    },
    async lookup(provider: Provider, input: string): Promise<RunResult<Evidence> | { invalid: true }> {
      const target = adapters[provider].validate(input)
      if (!target) return { invalid: true }
      return run(provider, "lookup", async (key) => {
        const result = await adapters[provider].lookup(key, target)
        const redact = (value: string) => value.includes(key) ? value.split(key).join("[redacted]") : value
        return {
          ...result, provider, target, retrievedAt: new Date(now()).toISOString(),
          facts: result.facts.map(({ label, value }) => ({ label: redact(label), value: redact(value) })),
        }
      })
    },
  }
}
