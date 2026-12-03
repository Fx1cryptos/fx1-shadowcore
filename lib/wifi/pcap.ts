// Classic pcap 2.4, microsecond timestamps, raw IEEE 802.11 only.
// Walk record boundaries before interpreting any frame-control bits. Never read payloads.
export const pcapVersion = "pcap-80211/1"
export const maxCaptureBytes = 1024 * 1024
export const maxRecords = 512

export function validateCapture(data: Buffer, budget: number, alive: () => boolean) {
  if (!Number.isSafeInteger(budget) || budget < 1 || data.length < 24 || data.length > maxCaptureBytes || !alive()) return
  const magic = data.readUInt32BE(0)
  if (magic !== 0xa1b2c3d4 && magic !== 0xd4c3b2a1) return
  const little = magic === 0xd4c3b2a1
  const u16 = (i: number) => little ? data.readUInt16LE(i) : data.readUInt16BE(i)
  const u32 = (i: number) => little ? data.readUInt32LE(i) : data.readUInt32BE(i)
  const snap = u32(16)
  if (u16(4) !== 2 || u16(6) !== 4 || u32(8) || u32(12) || !snap || snap > 65535 || u32(20) !== 105) return
  const offsets: number[] = []
  for (let i = 24; i < data.length;) {
    if (offsets.length >= Math.min(budget, maxRecords) || !alive() || data.length - i < 16) return
    const cap = u32(i + 8), original = u32(i + 12)
    if (u32(i + 4) >= 1_000_000 || cap < 2 || cap > snap || cap > original || cap > data.length - i - 16) return
    offsets.push(i + 16)
    i += 16 + cap
  }
  return offsets
}

export function summarizeFrameControls(data: Buffer, offsets: readonly number[], alive: () => boolean) {
  const counts = { management: 0, control: 0, data: 0, unknown: 0 }
  const labels = ["management", "control", "data", "unknown"] as const
  for (const i of offsets) {
    if (!alive()) return
    const fc = data[i]
    counts[(fc & 3) === 0 ? labels[(fc >> 2) & 3] : "unknown"]++
  }
  return counts
}
