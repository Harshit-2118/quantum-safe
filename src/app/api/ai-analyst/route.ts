import { NextRequest, NextResponse } from "next/server";
import { offlineAnalyst, type AnalystInput, type AnalystResult } from "@/lib/ai-offline-analyst";

const SYSTEM_PROMPT =
  "You are a senior post-quantum cryptography analyst briefing a security research team. " +
  "You assess static-analysis findings about weak cryptography. Be technically precise: " +
  "reference Shor's algorithm for asymmetric primitives, Grover speedup for symmetric/hashes, " +
  "NIST FIPS 203 (ML-KEM) / 204 (ML-DSA) / 205 (SLH-DSA), hybrid X25519MLKEM768, and CNSA 2.0 " +
  "timelines where relevant. If the matched text looks like a comment, variable name, import, " +
  "string literal, test file, or documentation rather than an active crypto call, say so and lean toward " +
  "likely-false-positive. Respond with ONLY a JSON object, no markdown fences, matching exactly: " +
  '{"verdict":"confirmed|likely-false-positive|needs-review",' +
  '"quantumImpact":"<2-4 sentences: the quantum attack path for this specific code>",' +
  '"migrationPlan":"<2-4 sentences: the concrete replacement for THIS snippet, naming the PQC primitive or safe classical alternative>",' +
  '"riskNarrative":"<2-3 quotable sentences for a risk register>"}';

const ALLOWED = ["confirmed", "likely-false-positive", "needs-review"];

function buildUserPrompt(input: AnalystInput): string {
  return (
    `Assess this static-analysis finding.\n` +
    `File: ${input.file} (line ${input.line})\n` +
    `Detected rule: ${input.ruleName} [${input.category}, severity ${input.severity}]\n` +
    `Matched text: ${input.matchedText}\n` +
    `Rule explanation: ${input.explanation}\n` +
    `Recommended migration: ${input.recommendation}\n` +
    `NIST migration deadline: ${input.migrationDeadline}\n` +
    `Known real-world attack: ${input.realWorldAttack}\n` +
    `Business risk note: ${input.businessRisk}` +
    (input.codeContext
      ? `\n\nSurrounding code context (line numbers prefixed):\n${input.codeContext}`
      : "")
  );
}

/** Defensive parse: strip markdown fences, slice to the outermost JSON object. */
function parseVerdictJson(raw: string): Omit<AnalystResult, "model" | "mode" | "analyzedAt" | "signals"> | null {
  if (!raw) return null;
  const cleaned = raw.replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/i, "").trim();
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) return null;
  try {
    const parsed = JSON.parse(cleaned.slice(start, end + 1));
    return {
      verdict: ALLOWED.includes(parsed.verdict) ? parsed.verdict : "needs-review",
      quantumImpact: String(parsed.quantumImpact ?? ""),
      migrationPlan: String(parsed.migrationPlan ?? ""),
      riskNarrative: String(parsed.riskNarrative ?? ""),
    };
  } catch {
    return null;
  }
}

function toResult(
  core: Omit<AnalystResult, "model" | "mode" | "analyzedAt" | "signals">,
  model: string,
  mode: AnalystResult["mode"]
): AnalystResult {
  return {
    ...core,
    signals: [],
    model,
    mode,
    analyzedAt: new Date().toISOString(),
  };
}

async function chatCompletionsFetch(
  baseUrl: string,
  apiKey: string,
  model: string,
  userPrompt: string,
  timeoutMs: number
): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        messages: [
          { role: "system", content: SYSTEM_PROMPT },
          { role: "user", content: userPrompt },
        ],
        temperature: 0.2,
      }),
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data?.choices?.[0]?.message?.content ?? null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Use the endpoint and credentials configured specifically for the analyst. */
async function tryEnvLlm(input: AnalystInput): Promise<AnalystResult | null> {
  const { AI_API_KEY: apiKey, AI_BASE_URL: baseUrl, AI_MODEL: model } = process.env;
  if (!apiKey || !baseUrl || !model) return null;

  const raw = await chatCompletionsFetch(baseUrl.replace(/\/+$/, ""), apiKey, model, buildUserPrompt(input), 25_000);
  const core = parseVerdictJson(raw ?? "");
  if (!core || !core.quantumImpact) return null;
  return toResult(core, model, "llm");
}

export async function POST(request: NextRequest) {
  let input: AnalystInput;
  let useProvider = false;
  try {
    const body = await request.json();
    useProvider = body?.useProvider === true;
    const {
      file = "unknown",
      line = 0,
      matchedText = "",
      ruleName = "",
      category = "",
      severity = "",
      explanation = "",
      recommendation = "",
      realWorldAttack = "",
      businessRisk = "",
      migrationDeadline = "2030 (see NIST IR 8547)",
      codeContext = "",
    } = body ?? {};

    if (!ruleName || !matchedText) {
      return NextResponse.json(
        { error: "ruleName and matchedText are required." },
        { status: 400 }
      );
    }

    input = {
      file,
      line,
      matchedText,
      ruleName,
      category,
      severity,
      explanation,
      recommendation,
      realWorldAttack,
      businessRisk,
      migrationDeadline,
      codeContext: codeContext || undefined,
    };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (useProvider) {
    const analysis = await tryEnvLlm(input);
    if (analysis) return NextResponse.json(analysis);
    return NextResponse.json(
      { error: "The configured provider is unavailable. You can still analyze offline." },
      { status: 503 },
    );
  }

  return NextResponse.json(offlineAnalyst(input));
}
