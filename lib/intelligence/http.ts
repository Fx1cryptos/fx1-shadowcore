import https from "node:https"
import { Readable } from "node:stream"

// Shodan requires its key in the query string. Keep that URL out of Next's
// fetch wrapper, which can include the full URL in spans and dev logs.
export const shodanTransport: typeof fetch = (input, init) => new Promise((resolve, reject) => {
  const url = new URL(input instanceof Request ? input.url : input)
  if (url.origin !== "https://api.shodan.io") {
    reject(new Error("Invalid Shodan endpoint"))
    return
  }
  const request = https.get(url, { headers: Object.fromEntries(new Headers(init?.headers)), signal: init?.signal ?? undefined }, (upstream) => {
    const upstreamStatus = upstream.statusCode ?? 0
    const status = upstreamStatus >= 200 && upstreamStatus <= 599 ? upstreamStatus : 502
    const headers = new Headers()
    const retry = upstream.headers["retry-after"]
    if (typeof retry === "string") headers.set("retry-after", retry)
    // Native HTTPS never follows redirects; discard unsuccessful responses
    // without exposing their body to the application.
    if (status !== 200) {
      upstream.destroy()
      resolve(new Response(null, { status, headers }))
      return
    }
    resolve(new Response(Readable.toWeb(upstream) as ReadableStream<Uint8Array>, { status, headers }))
  })
  request.on("error", reject)
})

export class ProviderError extends Error {
  readonly status: number
  readonly reason: "http" | "timeout" | "unavailable" | "invalid_response" | "authentication_failed"
  readonly retryAfter?: number

  constructor(status: number, reason: ProviderError["reason"] = "http", retryAfter?: number) {
    super("Provider request failed")
    this.status = status
    this.reason = reason
    this.retryAfter = retryAfter
  }
}

export async function boundedJson(body: ReadableStream<Uint8Array> | null, limit: number): Promise<unknown> {
  if (!body) throw new Error("Empty response")
  const reader = body.getReader()
  let size = 0
  const decoder = new TextDecoder()
  let text = ""
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > limit) {
        void reader.cancel().catch(() => {})
        throw new Error("Body too large")
      }
      text += decoder.decode(value, { stream: true })
    }
    return JSON.parse(text + decoder.decode())
  } finally {
    reader.releaseLock()
  }
}

function parseRetryAfter(header: string | null) {
  if (!header) return undefined
  const seconds = /^\d+$/.test(header) ? Number(header) : Math.ceil((Date.parse(header) - Date.now()) / 1000)
  return Number.isFinite(seconds) ? Math.min(86_400, Math.max(1, seconds)) : undefined
}

export async function requestJson(url: string | URL, headers: Record<string, string> = {},
  fetcher: typeof fetch = fetch, timeoutMs = 8_000) {
  const signal = AbortSignal.timeout(timeoutMs)
  try {
    const response = await fetcher(url, {
      headers: { accept: "application/json", ...headers }, signal, redirect: "error", cache: "no-store",
    })
    if (!response.ok) {
      void response.body?.cancel().catch(() => {})
      // NVD can report an invalid key in its diagnostic header instead of a 401.
      // Match only the credential diagnostic; never return or persist the header.
      const invalidNvdKey = new URL(url).hostname === "services.nvd.nist.gov" &&
        [400, 403, 404].includes(response.status) &&
        /invalid api\s*key|api\s*key (?:is )?invalid/i.test(response.headers.get("message") ?? "")
      throw new ProviderError(response.status, invalidNvdKey ? "authentication_failed" : "http",
        parseRetryAfter(response.headers.get("retry-after")))
    }
    try {
      return await boundedJson(response.body, 2_000_000)
    } catch {
      if (signal.aborted) throw new ProviderError(0, "timeout")
      throw new ProviderError(response.status, "invalid_response")
    }
  } catch (error) {
    if (error instanceof ProviderError) throw error
    throw new ProviderError(0, signal.aborted ? "timeout" : "unavailable")
  }
}
