import { createHeartStatusHandler } from "../../../../lib/heart/status.ts"

export const runtime = "nodejs"

// Live identity, trusted grants and audit are deliberately not provisioned here.
// The only shipped route is read-only and fails closed until that wiring is reviewed.
export const GET = createHeartStatusHandler()
