import { Buffer } from "node:buffer"
import { crc32, inflateSync } from "node:zlib"

export const imageLimits = Object.freeze({ bytes: 4 * 1024 * 1024, dimension: 4096, pixels: 8 * 1024 * 1024, chunks: 2048 })
export interface ImageMetadata {
  readonly mediaType: "image/png"
  readonly width: number
  readonly height: number
  readonly sizeBytes: number
  readonly channels: 1 | 2 | 3 | 4
}
export type ImageFailure = "unsupported_media" | "too_large" | "dimensions_exceeded" | "unsupported_png" | "malformed_image"
export type ImageInspection = { readonly status: "validated"; readonly metadata: ImageMetadata } |
  { readonly status: ImageFailure }

const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
const ancillary = new Set(["gAMA", "sRGB", "pHYs"])
function channelsFor(color: number): ImageMetadata["channels"] | undefined {
  switch (color) {
    case 0: return 1
    case 2: return 3
    case 4: return 2
    case 6: return 4
  }
}

/** Non-interlaced, 8-bit grayscale/RGB with optional alpha. No pixel or ancillary payload is returned. */
export function inspectImage(bytes: Uint8Array): ImageInspection {
  if (!(bytes instanceof Uint8Array)) return { status: "unsupported_media" }
  if (bytes.byteLength > imageLimits.bytes) return { status: "too_large" }
  const image = Buffer.from(bytes)
  if (!image.subarray(0, signature.length).equals(signature)) {
    return { status: image.length > 0 && image.length < signature.length &&
      image.equals(signature.subarray(0, image.length)) ? "malformed_image" : "unsupported_media" }
  }
  let offset = signature.length
  let metadata: ImageMetadata | undefined
  let total = 0
  const compressed: Buffer[] = []
  const seen = new Set<string>()
  for (let chunks = 0; chunks < imageLimits.chunks; chunks++) {
    if (offset + 12 > image.length) return { status: "malformed_image" }
    const length = image.readUInt32BE(offset)
    const end = offset + length + 12
    if (end > image.length) return { status: "malformed_image" }
    const type = image.toString("latin1", offset + 4, offset + 8)
    const payload = image.subarray(offset + 8, end - 4)
    if (crc32(image.subarray(offset + 4, end - 4)) !== image.readUInt32BE(end - 4)) return { status: "malformed_image" }
    offset = end
    if (chunks === 0 && type !== "IHDR") return { status: "malformed_image" }
    switch (type) {
      case "IHDR": {
        if (metadata || length !== 13) return { status: "malformed_image" }
        const width = payload.readUInt32BE(0)
        const height = payload.readUInt32BE(4)
        if (!width || !height) return { status: "malformed_image" }
        if (width > imageLimits.dimension || height > imageLimits.dimension || width * height > imageLimits.pixels) {
          return { status: "dimensions_exceeded" }
        }
        const channels = channelsFor(payload[9])
        if (payload[8] !== 8 || !channels || payload[10] !== 0 || payload[11] !== 0 || payload[12] !== 0) {
          return { status: "unsupported_png" }
        }
        metadata = { mediaType: "image/png", width, height, sizeBytes: image.length, channels }
        break
      }
      case "IDAT":
        compressed.push(payload)
        total += length
        break
      case "IEND": {
        if (!metadata || !total || length !== 0 || offset !== image.length) return { status: "malformed_image" }
        const stride = 1 + metadata.width * metadata.channels
        const expected = stride * metadata.height
        try {
          const result = inflateSync(Buffer.concat(compressed, total), { info: true, maxOutputLength: expected }) as unknown as
            { buffer: Buffer; engine: { bytesWritten: number } }
          if (result.buffer.length !== expected || result.engine.bytesWritten !== total) return { status: "malformed_image" }
          for (let row = 0; row < expected; row += stride) {
            if (result.buffer[row] > 4) return { status: "malformed_image" }
          }
          return { status: "validated", metadata }
        } catch {
          return { status: "malformed_image" }
        }
      }
      default:
        if (!ancillary.has(type)) return { status: "unsupported_png" }
        if (seen.has(type) || compressed.length ||
            (type === "gAMA" && (length !== 4 || payload.readUInt32BE(0) === 0)) ||
            (type === "sRGB" && (length !== 1 || payload[0] > 3)) ||
            (type === "pHYs" && (length !== 9 || payload[8] > 1))) return { status: "malformed_image" }
        seen.add(type)
    }
  }
  return { status: "malformed_image" }
}
