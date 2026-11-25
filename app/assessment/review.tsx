"use client"

import { useState } from "react"
import type { FormEvent } from "react"
import type { createAssessmentReport } from "../../lib/assessment/report"

type Report = NonNullable<ReturnType<typeof createAssessmentReport>>

export function AssessmentReview() {
  const [report, setReport] = useState<Report>()
  const [error, setError] = useState("")
  const [archiveStatus, setArchiveStatus] = useState<"saved" | "failed" | "not_configured">()
  const [busy, setBusy] = useState(false)

  async function importEvidence(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const file = data.get("evidence")
    setReport(undefined)
    setError("")
    setArchiveStatus(undefined)
    if (!(file instanceof File) || !file.size || file.size > 65_536 || data.get("authorized") !== "on") {
      setError("Select a JSON file no larger than 64 KiB and confirm authorization.")
      return
    }
    setBusy(true)
    try {
      const payload = JSON.parse(await file.text())
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error()
      const response = await fetch("/api/assessment", {
        method: "POST",
        headers: { "content-type": "application/json", "x-fx1-request": "1" },
        body: JSON.stringify({ ...payload, authorizedToReview: true, archive: data.get("archive") === "on" }),
      })
      const result = await response.json()
      if (!response.ok) setError(result.error ?? "Evidence could not be reviewed.")
      else {
        setReport(result.report)
        setArchiveStatus(result.storage)
        form.reset()
      }
    } catch {
      setError("Could not read the JSON evidence or reach the review service.")
    } finally {
      setBusy(false)
    }
  }

  function download() {
    if (!report) return
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }))
    const link = document.createElement("a")
    link.href = url
    link.download = `fx1-review-${report.assessmentId}.json`
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <section className="space-y-4 rounded-2xl border border-white/10 bg-[#0a1630] p-5">
      <h2 className="font-semibold">Evidence and reporting</h2>
      <p className="text-sm text-slate-400">Import normalized JSON from an authorized assessment. Use UUID references for the assessment, authorization, and evidence. Leave raw output and secrets out of the file.</p>
      <form className="space-y-3" method="post" onSubmit={importEvidence}>
        <label className="block text-sm">Evidence file <input name="evidence" type="file" accept=".json,application/json" required className="block w-full" /></label>
        <label className="flex gap-2 text-sm"><input name="authorized" type="checkbox" required /> I am authorized to review this evidence.</label>
        <label className="flex gap-2 text-sm"><input name="archive" type="checkbox" /> Save an unverified copy to the private server archive.</label>
        <button disabled={busy} className="rounded-lg border border-[#526bb1] px-3 py-2 text-sm">{busy ? "Validating…" : "Review evidence"}</button>
      </form>
      {error && <p role="alert" className="text-sm text-amber-300">{error}</p>}
      {report && (
        <div className="space-y-3 border-t border-white/10 pt-4">
          <h3 className="font-semibold">Imported evidence · Unverified</h3>
          {archiveStatus && <p role="status" className="text-sm text-slate-300">{
            archiveStatus === "saved" ? "Saved to the private server archive." :
              archiveStatus === "not_configured" ? "Archive not configured. You can still download the report." :
                "Archive write failed. You can still download the report."
          }</p>}
          <p className="break-words text-sm text-slate-400">{report.tool} · Assessment {report.assessmentId} · Authorization {report.authorizationRef}</p>
          {report.tool === "Sherlock" && (
            <div className="space-y-1 text-sm text-slate-300">
              <p>Submitted username: {report.username} · Reported tool version: {report.toolVersion}</p>
              <p>Investigation purpose: {report.investigationPurpose}</p>
              <p>Reported execution: {report.executedAt} · Source: external Sherlock report</p>
              <p>These are publicly sourced observations. A username match is not proof of identity.</p>
            </div>
          )}
          <ul className="space-y-2">
            {report.observations.map(item => (
              <li className="break-words rounded-lg border border-white/10 p-3" key={item.evidenceRef}>
                {"sourceUrl" in item ? <>
                  <p className="font-medium">{item.status.replace("_", " ")}</p>
                  <p className="text-sm">Source: {item.sourceUrl}</p>
                  <p className="text-sm text-slate-400">Observed {item.observedAt} · Evidence {item.evidenceRef}</p>
                </> : <>
                  <p className="font-medium">{item.title}</p>
                  <p className="text-sm text-slate-400">Reported severity: {item.reportedSeverity} · Observed {item.observedAt} · Evidence {item.evidenceRef}</p>
                  {item.remediation && <p className="text-sm">Submitted remediation: {item.remediation}</p>}
                </>}
              </li>
            ))}
          </ul>
          <button className="rounded-lg border border-[#526bb1] px-3 py-2 text-sm" onClick={download}>Download report JSON</button>
          <button className="ml-3 text-sm text-slate-300 underline" onClick={() => setReport(undefined)}>Clear review</button>
        </div>
      )}
    </section>
  )
}
