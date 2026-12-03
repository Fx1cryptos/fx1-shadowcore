// Evaluation only. Inputs are human-labelled fixtures; there is no operational evidence writer.
// Each labelled region is one binary detection/classification decision.
export function scoreRegions(rows) {
  let scored = 0, falsePositives = 0, misses = 0, squaredError = 0
  for (const { expected, probability } of rows) {
    if (typeof expected !== "boolean") throw Error("invalid label")
    if (probability === null) continue // engine unavailable or abstains
    if (!Number.isFinite(probability) || probability < 0 || probability > 1) throw Error("invalid confidence")
    scored++
    falsePositives += Number(!expected && probability >= 0.5)
    misses += Number(expected && probability < 0.5)
    squaredError += (probability - Number(expected)) ** 2
  }
  return { scored, abstentions: rows.length - scored, falsePositives: scored ? falsePositives : null,
    misses: scored ? misses : null, brier: scored ? squaredError / scored : null }
}
export function maskOverlap(expected, observed) {
  if (observed === null) return null
  if (expected.length !== observed.length || expected.length > 65536) throw Error("incompatible masks")
  let intersection = 0, union = 0
  for (let i = 0; i < expected.length; i++) {
    if (![0, 1].includes(expected[i]) || ![0, 1].includes(observed[i])) throw Error("invalid mask")
    intersection += expected[i] & observed[i]
    union += expected[i] | observed[i]
  }
  return union ? intersection / union : null
}
