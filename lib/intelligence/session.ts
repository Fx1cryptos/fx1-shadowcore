import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"

const cookie = "__Host-fx1-intelligence"
const ttl = 60 * 60

export function operatorKey(env = process.env) {
  const key = env.FX1_INTELLIGENCE_OPERATOR_KEY?.trim()
  return key && key.length >= 32 && key.length <= 512 ? key : undefined
}

const digest = (value: string) => createHash("sha256").update(value).digest()
export const matchesOperatorKey = (input: string, key: string) => timingSafeEqual(digest(input), digest(key))
const signature = (key: string, payload: string) => createHmac("sha256", key)
  .update(`fx1-intelligence-session:v1:${payload}`).digest("base64url")
const attributes = "Path=/; HttpOnly; Secure; SameSite=Strict"

export function createSessionCookie(key: string) {
  const payload = `${Math.floor(Date.now() / 1000) + ttl}.${randomBytes(16).toString("base64url")}`
  return `${cookie}=${payload}.${signature(key, payload)}; ${attributes}; Max-Age=${ttl}`
}

export const clearSessionCookie = () => `${cookie}=; ${attributes}; Max-Age=0`

export function authorized(request: Request, key: string) {
  const candidate = request.headers.get("cookie")?.split(";").find((pair) => pair.trimStart().startsWith(`${cookie}=`))
  const token = candidate?.trim().slice(cookie.length + 1)
  const parsed = /^(\d{10})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(token ?? "")
  if (!parsed) return false
  const [, expiry, nonce, provided] = parsed
  const now = Math.floor(Date.now() / 1000)
  return Number(expiry) > now && Number(expiry) <= now + ttl
    && timingSafeEqual(Buffer.from(provided), Buffer.from(signature(key, `${expiry}.${nonce}`)))
}
