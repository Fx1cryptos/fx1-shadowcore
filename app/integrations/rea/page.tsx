import Link from "next/link"
import { getAndroidReaReadiness } from "../../../lib/rea/android-acceptance"
import { getReaDashboard, offlineReaAdapter } from "../../../lib/rea/adapter"

export default async function ReaIntegrationPage() {
  // This page only reads the local offline adapter. It never starts a probe
  // or exposes task controls, whether or not local tools exist on PATH.
  const { health, capabilities, recentTasks } = await getReaDashboard(offlineReaAdapter)
  const android = getAndroidReaReadiness()
  const fields = [
    ["Worker installation status", health.installation === "verified" ? "Verified" : "Not verified"],
    ["Worker version", health.version ?? "Unknown"],
    ["Connection status", health.connection === "disabled" ? "Disabled" : health.connection],
    ["Last health check", health.checkedAt ?? "Never"],
    ["Android worker bridge", "Offline"],
    ["Task execution", "Disabled"],
  ]
  const card = "rounded-2xl border border-white/10 bg-[#0a1630] p-5"

  return (
    <main className="min-h-screen bg-[#050b1c] px-5 py-8 text-slate-100 sm:px-8">
      <div className="mx-auto max-w-5xl">
        <Link href="/" className="text-sm text-[#a7bfff] hover:underline">← Command Center</Link>
        <header className="mb-8 mt-7">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-[#9bb7ff]">FX1 ShadowCore</p>
          <h1 className="mt-2 text-3xl font-semibold">REA Integration</h1>
          <p className="mt-2 text-sm text-slate-400">The Android bridge is offline and task execution is disabled.</p>
        </header>
        <section className={card} aria-label="REA readiness">
          <h2 className="font-semibold">Readiness</h2>
          <dl className="mt-4 grid gap-5 sm:grid-cols-2">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="text-sm text-slate-400">{label}</dt>
                <dd className="mt-1 font-medium">{value}</dd>
              </div>
            ))}
          </dl>
        </section>
        <section className={`${card} mt-4`} aria-label="Android Termux diagnostic">
          <h2 className="font-semibold">Android Termux diagnostic</h2>
          <p className="mt-2 text-sm text-slate-400">Owner diagnostic · No live worker connection</p>
          <p className="mt-2 text-sm">{android.cli} · {android.host}</p>
          <dl className="mt-3 grid gap-3 text-sm sm:grid-cols-2">
            {android.engines.map(({ name, label }) => (
              <div key={name}>
                <dt className="text-slate-400">{name}</dt>
                <dd>{label}</dd>
              </div>
            ))}
          </dl>
        </section>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <section className={card}>
            <h2 className="font-semibold">Available capabilities</h2>
            {capabilities.length ? <ul className="mt-2 list-disc pl-5 text-sm text-slate-300">
              {capabilities.map((capability) => <li key={capability}>Review approved evidence</li>)}
            </ul>
              : <p className="mt-2 text-sm text-slate-400">No capabilities verified.</p>}
          </section>
          <section className={card}>
            <h2 className="font-semibold">Recent task history</h2>
            {recentTasks.length ? <ul className="mt-2 space-y-2 text-sm text-slate-300">
              {recentTasks.map((task) => (
                <li key={task.id} className="break-all">
                  {task.id} · {task.state} · <time dateTime={task.submittedAt}>{task.submittedAt}</time>
                </li>
              ))}
            </ul>
              : <p className="mt-2 text-sm text-slate-400">No tasks recorded.</p>}
          </section>
        </div>
      </div>
    </main>
  )
}
