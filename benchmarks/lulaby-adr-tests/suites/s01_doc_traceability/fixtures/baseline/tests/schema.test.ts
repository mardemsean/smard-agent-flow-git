import { validateEnvelope } from "../src/schema";

// r[verify gov.typescript.schema]
export function verifySchemaValidation(): void {
  if (!validateEnvelope({ id: "adr-001", authority: "binding" })) {
    throw new Error("Expected valid governance envelope");
  }
}
