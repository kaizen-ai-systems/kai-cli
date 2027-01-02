import { matchStatus } from "@kaizen-ai-systems/sdk";
import { kai, sessionTenantId } from "@/lib/kai";

// Runs SQL of your own after Kaizen has proven that it reads one tenant only.
// guard() needs SQL verification, which an API can have turned off. It then
// throws VERIFY_NOT_ENABLED.
export async function GET(request: Request): Promise<Response> {
  const tenantId = await sessionTenantId(request);
  if (!tenantId) return Response.json({ error: "Sign in first." }, { status: 401 });
  // The ID becomes a part of the SQL, so only this form of it may.
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(tenantId)) throw new Error("unexpected form of a tenant ID");

  const report = await kai.tenant(tenantId).guard(
    `SELECT i.id, i.total_cents FROM public.invoices AS i WHERE i.org_id = '${tenantId}' ORDER BY i.id LIMIT 100`,
  );
  return matchStatus(report, {
    completed: ({ rows, truncated }) => Response.json({ rows, truncated }),
    abstained: () => Response.json({ error: "This report is not available." }, { status: 500 }),
    rejected: () => Response.json({ error: "This report is not available." }, { status: 500 }),
  });
}
