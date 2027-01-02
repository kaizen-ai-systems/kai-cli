import { matchStatus } from "@kaizen-ai-systems/sdk";
import { Router } from "express";
import { kai, sessionTenantId } from "./kai.js";

// Mount it behind express.json(): app.use("/api/reports", express.json(), reports)
export const reports = Router();

// Answers a question about the signed-in tenant. Kaizen gets the question and the
// tenant ID. The SQL that comes back runs here, and the rows stay here.
reports.post("/ask", async (request, response) => {
  const tenantId = await sessionTenantId(request);
  if (!tenantId) return void response.status(401).json({ error: "Sign in first." });

  const body = request.body as { question?: unknown } | undefined;
  const question = typeof body?.question === "string" ? body.question.trim() : "";
  if (!question) return void response.status(400).json({ error: "Enter a question." });

  const answer = await kai.tenant(tenantId).ask(question);
  matchStatus(answer, {
    completed: ({ rows, truncated }) => response.json({ rows, truncated }),
    needs_clarification: ({ question }) => response.status(422).json({ error: question }),
    abstained: () => response.status(422).json({ error: "No answer for this question." }),
    rejected: () => response.status(422).json({ error: "Ask in another way." }),
  });
});

// Runs SQL of your own after Kaizen has proven that it reads one tenant only.
// guard() needs SQL verification, which an API can have turned off. It then
// throws VERIFY_NOT_ENABLED.
reports.get("/invoices", async (request, response) => {
  const tenantId = await sessionTenantId(request);
  if (!tenantId) return void response.status(401).json({ error: "Sign in first." });
  // The ID becomes a part of the SQL, so only this form of it may.
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(tenantId)) throw new Error("unexpected form of a tenant ID");

  const report = await kai.tenant(tenantId).guard(
    `SELECT i.id, i.total_cents FROM app.invoices AS i WHERE i.org_id = CAST('${tenantId}' AS BINARY) ORDER BY i.id LIMIT 100`,
  );
  matchStatus(report, {
    completed: ({ rows, truncated }) => response.json({ rows, truncated }),
    abstained: () => response.status(500).json({ error: "This report is not available." }),
    rejected: () => response.status(500).json({ error: "This report is not available." }),
  });
});
