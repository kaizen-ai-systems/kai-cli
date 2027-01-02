import { matchStatus } from "@kaizen-ai-systems/sdk";
import { kai, sessionTenantId } from "@/lib/kai";

// Answers a question about the signed-in tenant. Kaizen gets the question and the
// tenant ID. The SQL that comes back runs here, and the rows stay here.
export async function POST(request: Request): Promise<Response> {
  const tenantId = await sessionTenantId(request);
  if (!tenantId) return Response.json({ error: "Sign in first." }, { status: 401 });

  const body = (await request.json().catch(() => null)) as { question?: unknown } | null;
  const question = typeof body?.question === "string" ? body.question.trim() : "";
  if (!question) return Response.json({ error: "Enter a question." }, { status: 400 });

  const answer = await kai.tenant(tenantId).ask(question);
  return matchStatus(answer, {
    completed: ({ rows, truncated }) => Response.json({ rows, truncated }),
    needs_clarification: ({ question }) => Response.json({ error: question }, { status: 422 }),
    abstained: () => Response.json({ error: "No answer for this question." }, { status: 422 }),
    rejected: () => Response.json({ error: "Ask in another way." }, { status: 422 }),
  });
}
