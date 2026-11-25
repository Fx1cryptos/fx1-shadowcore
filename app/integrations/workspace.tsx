"use client"

import Link from "next/link"
import { useEffect, useState } from "react"
import type { FormEvent } from "react"
import { catalog } from "../../lib/intelligence/catalog"
import type { Connection, Evidence, Provider, ProviderStatus } from "../../lib/intelligence/catalog"

type Session = "loading" | "locked" | "unconfigured" | "authorized" | "unavailable"
type Reply = { session?: Session; providers?: ProviderStatus[]; provider?: ProviderStatus; evidence?: Evidence; error?: string; storage?: "saved" | "not_configured" | "failed" }

const badgeText: Record<Connection, string> = {
  needs_configuration: "Needs configuration", unchecked: "Not checked", connected: "Connected",
  authentication_failed: "Authentication failed", access_denied: "Access denied", rate_limited: "Rate limited",
  unavailable: "Unavailable", timeout: "Timed out", invalid_response: "Invalid response",
}
const panel = "rounded-2xl border border-white/10 bg-[#0a1630] p-5"
const input = "w-full rounded-lg border border-white/20 bg-[#07132e] px-3 py-2 text-sm text-white"
const button = "rounded-lg border border-[#526bb1] px-3 py-2 text-sm font-medium text-[#d9e5ff] hover:bg-[#192e61] disabled:cursor-not-allowed disabled:opacity-50"

async function request(body?: object) {
  const response = await fetch("/api/intelligence", body ? {
    method: "POST",
    headers: { "content-type": "application/json", "x-fx1-request": "1" },
    body: JSON.stringify(body),
  } : { cache: "no-store" })
  const reply = await response.json() as Reply
  const wait = response.headers.get("retry-after")
  if (!response.ok && !reply.error) reply.error = "The intelligence API is unavailable."
  return { reply, status: response.status, message: reply.error && (wait ? `${reply.error} Retry in ${wait} seconds.` : reply.error) }
}

function saveEvidence(evidence: Evidence) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: "application/json" }))
  const link = document.createElement("a")
  link.href = url
  link.download = `fx1-${evidence.provider}-evidence.json`
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function Integrations() {
  const [session, setSession] = useState<Session>("loading")
  const [statuses, setStatuses] = useState<ProviderStatus[]>([])
  const [busy, setBusy] = useState<string>()
  const [message, setMessage] = useState<string>()
  const [lookup, setLookup] = useState<Provider>()
  const [evidence, setEvidence] = useState<Evidence>()
  const [storage, setStorage] = useState<Reply["storage"]>()

  useEffect(() => {
    let mounted = true
    request().then(({ reply }) => {
      if (!mounted) return
      setSession(reply.session ?? "unavailable")
      setStatuses(reply.providers ?? [])
    }).catch(() => { if (mounted) setSession("unavailable") })
    return () => { mounted = false }
  }, [])

  async function perform(body: { action: string; provider?: Provider; [key: string]: unknown }) {
    setBusy(body.provider ?? body.action)
    setMessage(undefined)
    if (body.action === "lookup" || body.action === "sign-out") setEvidence(undefined)
    try {
      const { reply, message: errorMessage, status } = await request(body)
      setMessage(errorMessage || (reply.storage === "failed" ? "The provider responded, but the private archive could not save this record." : undefined))
      if (reply.session) {
        setSession(reply.session)
        setStatuses(reply.providers ?? [])
        setLookup(undefined)
      }
      if (status === 401 && body.action !== "sign-in") {
        setSession("locked")
        setStatuses([])
        setEvidence(undefined)
        setLookup(undefined)
      }
      if (reply.provider) {
        const provider = reply.provider
        setStatuses((previous) => previous.map((item) => item.id === provider.id ? provider : item))
      }
      if (reply.evidence) {
        setEvidence(reply.evidence)
        setStorage(reply.storage)
      }
    } catch {
      setMessage("The intelligence API is unavailable. Try again.")
    } finally {
      setBusy(undefined)
    }
  }

  function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const credential = new FormData(event.currentTarget).get("operatorKey")
    event.currentTarget.reset()
    if (typeof credential === "string") void perform({ action: "sign-in", operatorKey: credential })
  }

  function submitLookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!lookup) return
    const form = new FormData(event.currentTarget)
    void perform({ action: "lookup", provider: lookup, target: form.get("target"), authorized: form.get("authorized") === "on" })
  }

  return (
    <>
      {session === "loading" && <p role="status">Loading integration settings…</p>}
      {session === "unavailable" && <p role="alert">Integration settings are unavailable. Reload this page to retry.</p>}
      {session === "unconfigured" && <div className={panel}><p className="font-semibold text-amber-300">NEEDS CONFIGURATION</p><p className="mt-2 text-sm text-slate-300">Set <code>FX1_INTELLIGENCE_OPERATOR_KEY</code> on the server to enable restricted access.</p></div>}
      {session === "locked" && (
        <form method="post" onSubmit={signIn} className={`${panel} max-w-md space-y-4`}>
          <h2 className="font-semibold">Operator sign-in</h2>
          <label className="block text-sm">Operator key<input className={`${input} mt-1`} type="password" name="operatorKey" autoComplete="off" maxLength={512} required /></label>
          <button className={button} disabled={Boolean(busy)}>Sign in</button>
        </form>
      )}
      {session === "authorized" && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-sm text-slate-400">Checks run on demand and can count toward provider limits.</p>
            <button className={button} disabled={Boolean(busy)} onClick={() => void perform({ action: "sign-out" })}>Sign out</button>
          </div>
          <section className="grid gap-4 md:grid-cols-2" aria-label="Providers">
            {statuses.map((item) => {
              const meta = catalog[item.id]
              return (
                <article className={panel} key={item.id}>
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <h2 className="font-semibold">{meta.name}</h2>
                    <span className={`rounded-full bg-white/5 px-2 py-1 text-xs font-semibold uppercase ${item.connection === "connected" ? "text-emerald-300" : item.connection === "unchecked" ? "text-slate-300" : "text-amber-300"}`}>{badgeText[item.connection]}</span>
                  </div>
                  <p className="mt-2 text-sm text-slate-300">{meta.capability}</p>
                  <dl className="mt-4 space-y-1 text-xs text-slate-400">
                    <div><dt className="inline">Module: </dt><dd className="inline">{meta.module}</dd></div>
                    <div><dt className="inline">Configuration: </dt><dd className="inline">{item.configuration === "configured" ? "Credential present" : item.missing.join(", ")}</dd></div>
                    <div><dt className="inline">Last check: </dt><dd className="inline">{item.lastCheckedAt ? new Date(item.lastCheckedAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt className="inline">Last successful check: </dt><dd className="inline">{item.lastSuccessAt ? new Date(item.lastSuccessAt).toLocaleString() : "Never"}</dd></div>
                    {Object.entries(item.usage ?? {}).map(([name, value]) => <div key={name}><dt className="inline">{name}: </dt><dd className="inline">{value}</dd></div>)}
                  </dl>
                  {item.id === "nvd" && <p className="mt-3 text-xs text-slate-400">NVD uses a keyed CVE request for its check; it has no dedicated credential validation endpoint.</p>}
                  <p className="mt-3 text-xs text-slate-300">{item.message}</p>
                  <div className="mt-4 flex flex-wrap gap-2">
                    <button className={button} disabled={Boolean(busy) || item.configuration === "missing"} onClick={() => void perform({ action: "check", provider: item.id })}>Check {meta.name}</button>
                    <Link href={`#lookup-${item.id}`} className={`${button} ${item.configuration === "missing" ? "hidden" : ""}`} aria-current={lookup === item.id ? "location" : undefined} onClick={() => { setLookup(item.id); setEvidence(undefined); setMessage(undefined) }}>Open lookup</Link>
                  </div>
                </article>
              )
            })}
          </section>
          {lookup && (
            <section className={panel} id={`lookup-${lookup}`}>
              <h2 className="font-semibold">{catalog[lookup].name} lookup</h2>
              <form onSubmit={submitLookup} key={lookup} className="mt-4 max-w-lg space-y-4">
                <label className="block text-sm">{catalog[lookup].targetLabel}<input name="target" maxLength={253} placeholder={catalog[lookup].example} className={`${input} mt-1`} required /></label>
                {lookup === "hibp" && <p className="text-xs text-slate-400">HIBP must verify this exact domain. Results contain aggregate counts and may be limited by your plan. Source: <a className="underline" href="https://haveibeenpwned.com/">Have I Been Pwned</a>.</p>}
                <label className="flex items-start gap-2 text-sm"><input type="checkbox" name="authorized" className="mt-1" required /> I am authorized to investigate this target.</label>
                <button className={button} disabled={Boolean(busy)}>Run lookup</button>
              </form>
            </section>
          )}
          {evidence && (
            <section className={panel} aria-label="Provider evidence">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div><h2 className="font-semibold">{catalog[evidence.provider].name} evidence</h2><p className="mt-1 break-all text-xs text-slate-400">{evidence.target} · Retrieved {new Date(evidence.retrievedAt).toLocaleString()}</p></div>
                <button className={button} onClick={() => saveEvidence(evidence)}>Download JSON</button>
              </div>
              <p className="mt-3 text-xs text-slate-400">Provider data alone does not confirm that an asset is vulnerable or that an account is safe.</p>
              {storage === "saved" && <p className="mt-1 text-xs text-slate-400">Saved to the private server archive.</p>}
              {evidence.outcome === "not_found"
                ? <p className="mt-4 text-sm">The provider returned no matching record.</p>
                : <dl className="mt-4 space-y-2 text-sm">{evidence.facts.map(({ label, value }, index) => <div className="break-words" key={index}><dt className="font-medium">{label}</dt><dd className="text-slate-300">{value}</dd></div>)}</dl>}
            </section>
          )}
          <p className="text-xs text-slate-400">This product uses data from the NVD API but is not endorsed or certified by the NVD.</p>
        </div>
      )}
      {busy && <p className="mt-4 text-sm text-slate-400" role="status">Request in progress…</p>}
      {message && <p className="mt-4 rounded-lg border border-amber-400/30 p-3 text-sm text-amber-200" role="alert">{message}</p>}
    </>
  )
}
