import { isIPv4 } from "node:net"
import { z } from "zod"
import type { Evidence, Provider } from "./catalog.ts"
import { ProviderError, requestJson, shodanTransport } from "./http.ts"

type Lookup = Pick<Evidence, "outcome" | "facts">
type Health = { usage?: Record<string, number> }
type Adapter = {
  validate: (target: string) => string | undefined
  health: (key: string) => Promise<Health>
  lookup: (key: string, target: string) => Promise<Lookup>
}

const text = (max: number) => z.string().trim().min(1).max(max)
const positiveInt = z.number().int().nonnegative()
const fact = (label: string, value: string | number | boolean) => ({ label, value: String(value) })
const found = (...facts: Lookup["facts"]): Lookup => ({ outcome: "found", facts })
const noRecord: Lookup = { outcome: "not_found", facts: [] }

function ipv4(target: string) { return isIPv4(target) ? target : undefined }
function domain(target: string) {
  const normalized = target.toLowerCase()
  return normalized.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(normalized)
    ? normalized : undefined
}

function check<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value)
  if (!result.success) throw new ProviderError(200, "invalid_response")
  return result.data
}

async function ifPresent(read: () => Promise<Lookup>): Promise<Lookup> {
  try {
    return await read()
  } catch (error) {
    if (error instanceof ProviderError && error.status === 404) return noRecord
    throw error
  }
}

export function createAdapters(fetcher?: typeof fetch, timeoutMs?: number): Record<Provider, Adapter> {
  const defaultTransport = fetch
  function get(url: string | URL, headers?: Record<string, string>, transport: typeof fetch = defaultTransport) {
    return requestJson(url, headers, fetcher ?? transport, timeoutMs)
  }
  function shodan(path: string, key: string, minify?: boolean) {
    const url = new URL(path, "https://api.shodan.io")
    url.searchParams.set("key", key)
    if (minify) url.searchParams.set("minify", "true")
    return get(url, undefined, shodanTransport)
  }
  function hibp(path: string, key: string) {
    return get(`https://haveibeenpwned.com/api/v3/${path}`, { "hibp-api-key": key, "user-agent": "FX1-ShadowCore" })
  }
  function grey(path: string, key: string) {
    return get(`https://api.greynoise.io/${path}`, { key })
  }
  async function cve(key: string, id: string) {
    const url = new URL("https://services.nvd.nist.gov/rest/json/cves/2.0")
    url.searchParams.set("cveId", id)
    return check(z.object({
      format: z.literal("NVD_CVE"),
      vulnerabilities: z.array(z.object({ cve: z.object({
        id: z.literal(id),
        descriptions: z.array(z.object({ lang: z.string(), value: text(4096) })),
        published: text(40),
        lastModified: text(40),
        vulnStatus: text(48).optional(),
        metrics: z.record(z.string(), z.unknown()).optional(),
      }) })).max(1),
    }), await get(url, { apiKey: key })).vulnerabilities[0]?.cve
  }

  return {
    shodan: {
      validate: ipv4,
      async health(key) {
        const plan = check(z.object({ plan: text(100), query_credits: positiveInt.optional(), scan_credits: positiveInt.optional() }), await shodan("/api-info", key))
        return { usage: {
          ...(plan.query_credits === undefined ? {} : { "Query credits": plan.query_credits }),
          ...(plan.scan_credits === undefined ? {} : { "Scan credits": plan.scan_credits }),
        } }
      },
      lookup(key, target) {
        return ifPresent(async () => {
          const host = check(z.object({
            ip_str: z.literal(target),
            ports: z.array(z.number().int().min(1).max(65535)).max(65535),
            org: z.string().trim().max(300).nullish(),
            hostnames: z.array(text(253)).default([]),
            last_update: text(40).nullish(),
          }), await shodan(`/shodan/host/${target}`, key, true))
          const ports = [...new Set(host.ports)].sort((a, b) => a - b)
          return found(
            ...(host.org ? [fact("Organization", host.org)] : []),
            ...(host.hostnames.length ? [fact("Indexed hostnames", host.hostnames.slice(0, 25).join(", "))] : []),
            fact("Indexed ports (up to 100)", ports.slice(0, 100).join(", ") || "None listed"),
            fact("Indexed port count", ports.length),
            ...(host.last_update ? [fact("Shodan last update", host.last_update)] : []),
          )
        })
      },
    },
    hibp: {
      validate: domain,
      async health(key) {
        check(z.object({ SubscriptionName: text(100) }), await hibp("subscription/status", key))
        return {}
      },
      async lookup(key, target) {
        const scopes = check(z.array(z.object({ DomainName: text(253) })), await hibp("subscribedDomains", key))
        if (!scopes.some(({ DomainName }) => DomainName.toLowerCase() === target)) throw new ProviderError(403)
        return ifPresent(async () => {
          const aliases = check(z.record(z.string(), z.array(text(200)).min(1)), await hibp(`breachedDomain/${target}`, key))
          const affected = Object.values(aliases)
          const breachNames = new Set(affected.flat())
          return affected.length
            ? found(fact("Addresses in returned records", affected.length), fact("Distinct breaches in returned records", breachNames.size))
            : noRecord
        })
      },
    },
    greynoise: {
      validate: ipv4,
      async health(key) {
        check(z.object({ message: z.literal("pong") }), await grey("ping", key))
        return {}
      },
      lookup(key, target) {
        return ifPresent(async () => {
          const ip = check(z.object({
            ip: z.literal(target), noise: z.boolean(), riot: z.boolean(),
            classification: text(64).optional(), name: text(300).optional(), last_seen: text(40).optional(),
          }), await grey(`v3/community/${target}`, key))
          return found(
            fact("Internet scanner observation", ip.noise ? "Observed" : "Not observed"),
            fact("Common services (RIOT) dataset", ip.riot ? "Listed" : "Not listed"),
            ...(ip.classification ? [fact("GreyNoise classification", ip.classification)] : []),
            ...(ip.name ? [fact("GreyNoise attribution", ip.name)] : []),
            ...(ip.last_seen ? [fact("Last seen", ip.last_seen)] : []),
          )
        })
      },
    },
    nvd: {
      validate(target) {
        return /^CVE-[0-9]{4}-[0-9]{4,19}$/i.test(target) ? target.toUpperCase() : undefined
      },
      async health(key) {
        // NVD has no dedicated credential check; make a keyed request for a known record.
        if (!await cve(key, "CVE-2024-0001")) throw new ProviderError(200, "invalid_response")
        return {}
      },
      async lookup(key, target) {
        const record = await cve(key, target)
        if (!record) return noRecord
        const severity = z.array(z.object({
          source: text(200).optional(),
          type: text(20).optional(),
          baseSeverity: text(20).optional(),
          cvssData: z.object({ baseScore: z.number().min(0).max(10), baseSeverity: text(20).optional() }),
        }))
        const scores = (["V40", "V31", "V30", "V2"] as const).flatMap((version) => {
          const data = record.metrics?.[`cvssMetric${version}`]
          if (data === undefined) return []
          return check(severity, data).slice(0, 10).map((entry) => fact(
            `CVSS ${({ V40: "4.0", V31: "3.1", V30: "3.0", V2: "2.0" })[version]}${entry.source ? ` · ${entry.source}` : ""}${entry.type ? ` (${entry.type})` : ""}`,
            `${entry.cvssData.baseScore} / 10${entry.cvssData.baseSeverity || entry.baseSeverity ? ` · ${entry.cvssData.baseSeverity ?? entry.baseSeverity}` : ""}`,
          ))
        })
        return found(
          fact("Description (English)", record.descriptions.find((item) => item.lang === "en")?.value ?? "No English description published"),
          fact("Published", record.published), fact("Last modified", record.lastModified),
          ...(record.vulnStatus ? [fact("NVD record status", record.vulnStatus)] : []),
          ...scores,
        )
      },
    },
  }
}
