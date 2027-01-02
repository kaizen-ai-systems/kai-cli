import { createClient } from "@kaizen-ai-systems/sdk";
import type { Request } from "express";
import { createPool } from "mysql2/promise";

// Server only: this client holds your API key and a database pool. Give the pool
// a role that can only read.
export const kai = createClient({
  apiKey: process.env.KAIZEN_API_KEY!,
  sourceId: process.env.KAIZEN_SOURCE_ID!,
  dialect: "mysql", // or "mariadb"
  db: createPool(process.env.DATABASE_URL!),
});

// Return the tenant of the signed-in user from your own session, never from the
// URL, a header that a client sends, or the body. Until you do, every request is
// refused.
export async function sessionTenantId(request: Request): Promise<string | null> {
  void request;
  return null;
}
