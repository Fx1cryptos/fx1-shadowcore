import { z } from "zod"
import { redactText } from "../mind/privacy.ts"
import { providerNames, type Mode, type ProviderAttempt, type ProviderName, type ProviderStatus, type RecommendationCode } from "./contracts.ts"

const nameSchema = z.enum(providerNames)
const configSchema = z.strictObject({
  model: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,95}$/)
    .refine((value) => !/^(?:sk-|AIza|ghp_|eyJ)|\/\//.test(value) && redactText(value, "public").status === "unchanged"),
  timeoutMs: z.number().int().min(1).max(5000),
})

/** In-process test protocol only. No evidence IDs, dates, text, roles, credentials, URLs or tools. */
export interface SyntheticProviderInput {
  readonly protocol: "brain-synthetic-v1"
  readonly mode: Mode
  readonly evidenceAliases: readonly string[]
}

export type SyntheticTransport = (fixture: SyntheticProviderInput, signal: AbortSignal) => Promise<unknown>
export type SyntheticPreference = { readonly code: RecommendationCode; readonly citations: readonly string[] }
export interface ReasoningProvider {
  readonly name: ProviderName
  health(): ProviderStatus
  simulate(fixture: SyntheticProviderInput): Promise<{ attempt: ProviderAttempt; output?: SyntheticPreference }>
}

const alias = z.string().regex(/^e[1-9][0-9]{0,2}$/)
const fixtureSchema = z.strictObject({
  protocol: z.literal("brain-synthetic-v1"),
  mode: z.enum(["evidence_analysis", "technical_research", "security_analysis", "pattern_detection",
    "contradiction_analysis", "root_cause", "risk_assessment", "recommendations", "intelligence_summary"] satisfies Mode[]),
  evidenceAliases: z.array(alias).max(384),
}).refine((fixture) => new Set(fixture.evidenceAliases).size === fixture.evidenceAliases.length)

class Timeout extends Error {}

/** Gemini, OpenAI, Claude (Anthropic) and Ollama select this contract by explicit name.
 * No vendor SDK, credential loading or network transport is shipped.
 */
export function createProviderAdapter(name: ProviderName, input?: unknown, transport?: SyntheticTransport): ReasoningProvider {
  const provider = nameSchema.parse(name)
  const config = configSchema.safeParse(input)
  let unavailable = false
  return {
    name: provider,
    health: () => ({
      provider, connection: "not_verified",
      state: !config.success ? "unconfigured" : unavailable ? "unavailable" : "configured",
    }),
    async simulate(fixture) {
      if (!config.success) return { attempt: { provider, result: "unconfigured", execution: "none" } }
      const meta = { provider, model: config.data.model }
      if (!transport) {
        unavailable = true
        return { attempt: { ...meta, result: "unavailable", execution: "none" } }
      }
      const validated = fixtureSchema.safeParse(fixture)
      if (!validated.success) {
        unavailable = true
        return { attempt: { ...meta, result: "failed", execution: "none" } }
      }
      const allowedAliases = new Set(validated.data.evidenceAliases)
      const controller = new AbortController()
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        const deadline = new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            reject(new Timeout())
            controller.abort()
          }, config.data.timeoutMs)
        })
        const raw = await Promise.race([deadline, Promise.resolve().then(() => transport(validated.data, controller.signal))])
        const output = parsePreference(raw)
        if (!output || !output.citations.every((citation) => allowedAliases.has(citation))) {
          unavailable = true
          return { attempt: { ...meta, result: "invalid_response", execution: "synthetic" } }
        }
        unavailable = false
        return { attempt: { ...meta, result: "synthetic_success", execution: "synthetic" }, output }
      } catch (error) {
        unavailable = true
        return { attempt: { ...meta, result: error instanceof Timeout ? "timeout" : "failed", execution: "synthetic" } }
      } finally {
        clearTimeout(timer)
      }
    },
  }
}

export function providerCatalog(
  configuration: Partial<Record<ProviderName, unknown>> = {},
  fixtures: Partial<Record<ProviderName, SyntheticTransport>> = {},
): Readonly<Record<ProviderName, ReasoningProvider>> {
  return {
    gemini: createProviderAdapter("gemini", configuration.gemini, fixtures.gemini),
    openai: createProviderAdapter("openai", configuration.openai, fixtures.openai),
    anthropic: createProviderAdapter("anthropic", configuration.anthropic, fixtures.anthropic),
    ollama: createProviderAdapter("ollama", configuration.ollama, fixtures.ollama),
  }
}

const preference = z.strictObject({
  code: z.enum(["collect_evidence", "verify_sources", "resolve_conflicts", "review_controls"]),
  citations: z.array(alias).max(32),
})

/** Strict output; provider text, directives, model metadata and ungrounded references are rejected. */
function parsePreference(input: unknown): SyntheticPreference | undefined {
  const parsed = preference.safeParse(input)
  return parsed.success && new Set(parsed.data.citations).size === parsed.data.citations.length ? parsed.data : undefined
}
