import Link from "next/link"
import { Integrations } from "./workspace"

export default function IntegrationSettingsPage() {
  return (
    <main className="min-h-screen bg-[#050b1c] px-5 py-8 text-slate-100 sm:px-8">
      <div className="mx-auto max-w-6xl">
        <Link href="/" className="text-sm text-[#a7bfff] hover:underline">← Command Center</Link>
        <header className="mb-8 mt-7">
          <p className="text-xs font-semibold uppercase tracking-[0.2em] text-[#9bb7ff]">FX1 ShadowCore</p>
          <h1 className="mt-2 text-3xl font-semibold">API Integration Settings</h1>
          <p className="mt-2 text-sm text-slate-400">Check provider connections and retrieve passive intelligence for authorized investigations.</p>
        </header>
        <Integrations />
      </div>
    </main>
  )
}
