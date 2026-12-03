import { z } from "zod"
import { id, timestamp } from "../mind/evidence.ts"
import type { EvidenceReference } from "./contracts.ts"

const origin = z.url({ protocol: /^https$/ }).refine((value) => {
  const url = new URL(value)
  return url.origin === value && /^[a-z\d-]+(?:\.[a-z\d-]+)*\.[a-z]{2,}$/i.test(url.hostname)
})

const publicRecord = z.strictObject({
  kind: z.literal("public_catalog"),
  sourceId: id,
  documentRef: id, // Resolves only through a trusted catalog, not through Brain.
  origin,
  retrievedAt: timestamp,
  publishedAt: timestamp.optional(),
  observedAt: timestamp.optional(),
  verification: z.literal("unverified"),
  limitations: z.array(z.enum(["provenance_only", "source_not_independently_verified", "incomplete"])).min(1).max(3),
}).refine((row) => [row.publishedAt, row.observedAt].every((date) => !date || Date.parse(date) <= Date.parse(row.retrievedAt)))

export type PublicResearchMetadata = z.infer<typeof publicRecord>
export type ResearchSource =
  | { readonly kind: "internal_mind"; readonly provenance: EvidenceReference }
  | PublicResearchMetadata

/** Future curated, authorized catalog. It accepts no URL and confers no verification. */
export interface ApprovedResearchCatalog {
  findByReference(documentRef: string): Promise<PublicResearchMetadata | null>
}

/** Validation of metadata from an approved catalog is not approval of the origin. */
export function validatePublicResearchMetadata(input: unknown): PublicResearchMetadata | undefined {
  const parsed = publicRecord.safeParse(input)
  return parsed.success ? parsed.data : undefined
}
