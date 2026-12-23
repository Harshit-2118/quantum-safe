"use client";

import { useState } from "react";
import {
  Atom,
  BrainCircuit,
  CircleAlert,
  FileSearch,
  ListChecks,
  Loader2,
  Map,
  Quote,
  ShieldCheck,
  ShieldX,
  HelpCircle,
  WifiOff,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { type Finding } from "@/lib/crypto-rules";

type Analysis = {
  verdict: "confirmed" | "likely-false-positive" | "needs-review";
  quantumImpact: string;
  migrationPlan: string;
  riskNarrative: string;
  signals?: string[];
  model: string;
  mode?: "llm" | "offline";
  analyzedAt: string;
};

const VERDICT_STYLE = {
  confirmed: {
    icon: <ShieldX className="h-3.5 w-3.5" />,
    label: "Confirmed weakness",
    cls: "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/25",
  },
  "likely-false-positive": {
    icon: <ShieldCheck className="h-3.5 w-3.5" />,
    label: "Likely false positive",
    cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/25",
  },
  "needs-review": {
    icon: <HelpCircle className="h-3.5 w-3.5" />,
    label: "Needs human review",
    cls: "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/25",
  },
} as const;

function Section({
  icon,
  title,
  children,
}: {
  icon: React.ReactNode;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground uppercase tracking-wide">
        {icon}
        {title}
      </div>
      <div className="text-sm leading-relaxed">{children}</div>
    </div>
  );
}

export function AiAnalystDialog({
  finding,
  contextText,
  open,
  onOpenChange,
}: {
  finding: Finding | null;
  contextText?: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (useProvider: boolean) => {
    if (!finding) return;
    setLoading(true);
    setError(null);
    setAnalysis(null);
    try {
      const response = await fetch("/api/ai-analyst", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          useProvider,
          file: finding.file,
          line: finding.line,
          matchedText: finding.matchedText,
          ruleName: finding.rule.name,
          category: finding.rule.category,
          severity: finding.rule.severity,
          explanation: finding.explanation,
          recommendation: finding.rule.recommendation,
          realWorldAttack: finding.rule.realWorldAttack,
          businessRisk: finding.rule.businessRisk,
          migrationDeadline: finding.rule.migrationDeadline,
          codeContext: contextText || undefined,
        }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Analysis failed");
      setAnalysis(data as Analysis);
    } catch (error) {
      setError(error instanceof Error ? error.message : "Analysis failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <BrainCircuit className="h-5 w-5 text-violet-600 dark:text-violet-400" />
            AI Analyst
          </DialogTitle>
          <DialogDescription>
            Offline analysis runs on the scanner server. Provider analysis shares the
            supplied finding details with the configured model endpoint.{" "}
            {contextText ? "The supplied code context is included." : "No surrounding code is attached."}
          </DialogDescription>
        </DialogHeader>

        {finding && (
          <div className="rounded-md border bg-muted/40 p-3 text-xs space-y-1">
            <div className="font-mono text-[11px] break-all">
              <span className="text-muted-foreground">{finding.file}:{finding.line}</span>
              {" → "}
              <span className="font-semibold">{finding.matchedText}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge variant="outline" className="text-[10px]">{finding.rule.name}</Badge>
              <Badge variant="outline" className="text-[10px]">{finding.rule.severity}</Badge>
            </div>
          </div>
        )}

        {finding && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={loading} onClick={() => void run(false)}>
              Analyze offline
            </Button>
            <Button size="sm" variant="outline" disabled={loading} onClick={() => void run(true)}>
              Send to configured provider
            </Button>
          </div>
        )}

        {loading && (
          <div className="py-10 flex flex-col items-center gap-3 text-muted-foreground">
            <Loader2 className="h-7 w-7 animate-spin text-violet-500" />
            <p className="text-sm">Analyst is reviewing the supplied information…</p>
          </div>
        )}

        {error && !loading && (
          <div className="space-y-3">
            <div className="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-700 dark:text-red-400">
              <CircleAlert className="h-4 w-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          </div>
        )}

        {analysis && !loading && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className={`gap-1 ${VERDICT_STYLE[analysis.verdict].cls}`}>
                {VERDICT_STYLE[analysis.verdict].icon}
                {VERDICT_STYLE[analysis.verdict].label}
              </Badge>
              <Badge variant="outline" className="text-[10px] text-muted-foreground">
                <Atom className="h-3 w-3 mr-1" />
                {analysis.model}
              </Badge>
              {analysis.mode === "offline" && (
                <Badge variant="outline" className="text-[10px] gap-1 border-sky-500/30 text-sky-700 dark:text-sky-400">
                  <WifiOff className="h-3 w-3" />
                  Offline analyst
                </Badge>
              )}
            </div>
            {analysis.signals && analysis.signals.length > 0 && (
              <Section icon={<ListChecks className="h-3.5 w-3.5" />} title="Triage signals">
                <ul className="list-disc pl-4 space-y-0.5 text-xs text-muted-foreground">
                  {analysis.signals.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </Section>
            )}
            <Separator />
            <Section icon={<Atom className="h-3.5 w-3.5" />} title="Quantum impact">
              {analysis.quantumImpact}
            </Section>
            <Section icon={<Map className="h-3.5 w-3.5" />} title="Migration plan">
              {analysis.migrationPlan}
            </Section>
            <Section icon={<Quote className="h-3.5 w-3.5" />} title="Risk narrative">
              <span className="italic">{analysis.riskNarrative}</span>
            </Section>
            <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
              <FileSearch className="h-3 w-3" />
              AI verdicts are advisory — keep the human in the loop for every
              migration decision.
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
