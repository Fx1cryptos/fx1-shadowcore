// Snapshot from the owner's REA 6.10.1 diagnostic. It is not a live worker
// report and must not change the offline adapter's health or capabilities.
export const androidReaAcceptance = {
  source: "owner_diagnostic",
  cli: { package: "rea-agents", version: "6.10.1", installation: "installed" },
  host: { status: "unsupported_host", detail: "android arm" },
  engines: [
    { name: "Hopper", status: "missing_analysis_engine" },
    { name: "Ghidra", status: "missing_analysis_engine" },
    { name: "IDA", status: "not_registered" },
    { name: "JADX", status: "unsupported_host" },
    { name: "Kuna", status: "not_configured" },
  ],
} as const

const statusLabels = {
  missing_analysis_engine: "Missing analysis engine",
  not_registered: "Not registered",
  unsupported_host: "Unsupported Host",
  not_configured: "Not configured",
} as const

export function getAndroidReaReadiness() {
  return {
    cli: `${androidReaAcceptance.cli.package} ${androidReaAcceptance.cli.version} installed`,
    host: `${statusLabels[androidReaAcceptance.host.status]} · ${androidReaAcceptance.host.detail}`,
    engines: androidReaAcceptance.engines.map(({ name, status }) => ({ name, label: statusLabels[status] })),
  }
}
