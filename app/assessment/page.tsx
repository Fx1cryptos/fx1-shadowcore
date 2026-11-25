import Link from "next/link"
import { headers } from "next/headers"
import { authorized, operatorKey } from "../../lib/intelligence/session"
import { assessmentTools } from "../../lib/assessment/report"
import { sherlockReadiness } from "../../lib/assessment/sherlock"
import { offlineWorker } from "../../lib/worker/evidence-contract"
import { AssessmentReview } from "./review"

export const dynamic = "force-dynamic"

export default async function AssessmentPage() {
  const sherlock = sherlockReadiness()
  const key = operatorKey()
  const cookie = (await headers()).get("cookie") ?? ""
  const signedIn = key && authorized(new Request("https://shadowcore.invalid", { headers: { cookie } }), key)

  return (
    <main className="min-h-screen bg-[#050b1c] px-5 py-8 text-slate-100 sm:px-8">
      <div className="mx-auto max-w-5xl space-y-6">
        <Link href="/" className="text-sm text-[#a7bfff] hover:underline">← Command Center</Link>
        <header>
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-[#9bb7ff]">FX1 ShadowCore</p>
          <h1 className="mt-2 text-3xl font-semibold">Penetration Testing Tools Center</h1>
          <p className="mt-2 text-sm text-slate-400">Review evidence collected outside this workspace. Scan execution is disabled.</p>
        </header>
        <section className="rounded-2xl border border-white/10 bg-[#0a1630] p-5" aria-label="Tool and worker readiness">
          <h2 className="font-semibold">Tool and worker readiness</h2>
          <p className="mt-2 text-sm text-amber-300">Worker: not configured · No tool installation verified</p>
          <p className="mt-1 text-sm text-slate-400">Enrollment: {offlineWorker.enrollment} · Execution: {offlineWorker.execution}</p>
          <ul className="mt-4 grid gap-2 text-sm sm:grid-cols-2">
            {assessmentTools.map(tool => <li key={tool} className="rounded-lg border border-white/10 px-3 py-2">{tool} · Execution disabled</li>)}
          </ul>
          <article className="mt-3 rounded-lg border border-white/10 px-3 py-3 text-sm">
            <h3 className="font-medium">Sherlock</h3>
            <p className="mt-1 text-slate-400">Review public username observations from an authorized investigation.</p>
            <dl className="mt-2 grid gap-2 sm:grid-cols-2">
              <div><dt>Installation</dt><dd className="text-slate-400">{sherlock.installation}</dd></div>
              <div><dt>Verified version</dt><dd className="text-slate-400">{sherlock.version ?? "Unknown"}</dd></div>
              <div><dt>Worker compatibility</dt><dd className="text-slate-400">{sherlock.compatibility}</dd></div>
              <div><dt>Execution</dt><dd className="text-slate-400">{sherlock.execution}</dd></div>
              <div><dt>Last health check</dt><dd className="text-slate-400">{sherlock.health}{sherlock.checkedAt && ` · ${sherlock.checkedAt}`}</dd></div>
            </dl>
          </article>
          <Link href="/integrations/rea" className="mt-4 inline-block text-sm text-[#a7bfff] hover:underline">REA readiness</Link>
        </section>
        {signedIn ? <AssessmentReview /> : (
          <section className="rounded-2xl border border-white/10 bg-[#0a1630] p-5">
            <h2 className="font-semibold">Evidence and reporting</h2>
            {!key ? <p className="mt-2 text-sm text-amber-300">Needs configuration · Configure operator access in the server environment.</p>
              : <Link href="/integrations" className="mt-2 inline-block text-sm text-[#a7bfff] hover:underline">Sign in through API Integration Settings</Link>}
          </section>
        )}
      </div>
    </main>
  )
}
