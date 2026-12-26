"use client";

import { useEffect, useState } from "react";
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

import { createCatalogAnalysisSession, type CatalogAnalysisState, type AnalystAction } from "@/lib/phase1-web-client";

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
  open,
  onOpenChange,
}: {
  finding: Finding | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [state, setState] = useState<CatalogAnalysisState>({ phase: "idle", catalogId: null, providerBlocked: false });
  const [session] = useState(() => createCatalogAnalysisSession(setState));
  const catalogId = finding?.rule.name ?? null;

  useEffect(() => {
    session.reset(open ? catalogId : null);
    return () => session.dispose();
  }, [session, catalogId, open]);

  const current = open && state.catalogId === catalogId;
  const loading = current && state.phase === "pending";
  const error = current && state.phase === "error" ? state.message : null;
  const providerBlocked = current && state.providerBlocked;
  const analysis = current && state.phase === "complete" && state.result.catalogId === catalogId
    ? state.result.analysis : null;

  const run = async (action: AnalystAction) => {
    if (catalogId && open) await session.run(catalogId, action);
  };

  const close = (next: boolean) => {
    if (!next) session.reset(null);
    onOpenChange(next);
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-w-xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <BrainCircuit className="h-5 w-5 text-violet-600 dark:text-violet-400" />
            AI Analyst
          </DialogTitle>
          <DialogDescription>
            Both actions use only the named catalog entry. No scanned text, file path,
            line number or surrounding code is sent. Offline analysis runs on the scanner
            server. External provider analysis requires deployment enablement and server
            authorization; requesting it does not confer access.
          </DialogDescription>
        </DialogHeader>

        {finding && (
          <div className="rounded-md border bg-muted/40 p-3 text-xs space-y-1">
            <div className="font-mono text-[11px] break-all">
              <span className="text-muted-foreground">Catalog guidance: </span>
              <span className="font-semibold">{finding.rule.name}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge variant="outline" className="text-[10px]">{finding.rule.name}</Badge>
              <Badge variant="outline" className="text-[10px]">{finding.rule.severity}</Badge>
            </div>
          </div>
        )}

        {finding && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={loading} onClick={() => void run("offline")}>
              Analyze offline
            </Button>
            <Button size="sm" variant="outline" disabled={loading || providerBlocked} onClick={() => void run("provider")}>
              Request provider analysis
            </Button>
            {providerBlocked && <p role="status" className="w-full text-xs text-muted-foreground">
              Provider access is not available for this dialog. Offline analysis remains available.
            </p>}
          </div>
        )}

        {loading && (
          <div role="status" aria-live="polite" className="py-10 flex flex-col items-center gap-3 text-muted-foreground">
            <Loader2 className="h-7 w-7 animate-spin text-violet-500" />
            <p className="text-sm">Analyst is reviewing catalog guidance…</p>
          </div>
        )}

        {error && !loading && (
          <div className="space-y-3">
            <div role="alert" className="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-700 dark:text-red-400">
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
              Catalog guidance is advisory, not a review of your source or proof
              of deployed use. Keep the human in the loop for every migration decision.
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
