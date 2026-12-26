import { createAnalystHandler, serverAnalystDeployment } from "../../../lib/ai-analyst-service";

// No default trust in client booleans, cookies, proxy identity headers, or
// browser-visible service tokens. Provider access requires a real server
// authorization integration in addition to explicit deployment enablement.
const handler = createAnalystHandler({ deployment: serverAnalystDeployment });
export async function POST(request: Request): Promise<Response> {
  return handler(request);
}
