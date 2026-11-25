export const catalog = {
  shodan: { name: "Shodan", key: "SHODAN_API_KEY", module: "Network Analysis", capability: "Indexed host details and observed internet-facing ports", targetLabel: "IPv4 address", example: "203.0.113.10" },
  hibp: { name: "Have I Been Pwned", key: "HIBP_API_KEY", module: "Exposure Monitoring", capability: "Aggregate exposure for HIBP-verified domains", targetLabel: "Verified domain", example: "example.com" },
  greynoise: { name: "GreyNoise", key: "GREYNOISE_API_KEY", module: "Network Analysis", capability: "IP context, scanner observations and common services", targetLabel: "IPv4 address", example: "203.0.113.10" },
  nvd: { name: "National Vulnerability Database", key: "NVD_API_KEY", module: "Findings & Evidence", capability: "CVE records, descriptions and published CVSS severity", targetLabel: "CVE ID", example: "CVE-2024-0001" },
} as const

export type Provider = keyof typeof catalog
export type Connection = "needs_configuration" | "unchecked" | "connected" | "authentication_failed" |
  "access_denied" | "rate_limited" | "unavailable" | "timeout" | "invalid_response"

export type ProviderStatus = {
  id: Provider
  configuration: "configured" | "missing"
  connection: Connection
  missing: string[]
  lastCheckedAt?: string
  lastSuccessAt?: string
  retryAfterSeconds?: number
  message?: string
  usage?: Record<string, number>
}

export type Evidence = {
  provider: Provider
  target: string
  retrievedAt: string
  outcome: "found" | "not_found"
  facts: { label: string; value: string }[]
}
