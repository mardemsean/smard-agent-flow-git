export interface GovernanceEnvelope {
  readonly id: string;
  readonly authority: "binding" | "derived" | "exploratory";
}

// r[impl gov.typescript.schema]
export function validateEnvelope(input: GovernanceEnvelope): boolean {
  return input.id.trim().length > 0 && ["binding", "derived", "exploratory"].includes(input.authority);
}
