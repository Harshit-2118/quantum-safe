"use client";

import {
  BookOpen,
  Building2,
  Clock,
  Code2,
  Lightbulb,
  MapPin,
  MessagesSquare,
  ShieldAlert,
  Target,
  Wrench,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";
import { type DetectionRule } from "@/lib/crypto-rules";

function severityColor(severity: string) {
  switch (severity) {
    case "Critical":
      return "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/25";
    case "High":
      return "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/25";
    case "Medium":
      return "bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/25";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

function categoryColor(category: string) {
  switch (category) {
    case "Asymmetric":
      return "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400";
    case "Hash":
      return "bg-violet-500/10 text-violet-700 dark:text-violet-400";
    case "Symmetric":
      return "bg-rose-500/10 text-rose-700 dark:text-rose-400";
    case "Protocol":
      return "bg-orange-500/10 text-orange-700 dark:text-orange-400";
    case "Key Exchange":
      return "bg-teal-500/10 text-teal-700 dark:text-teal-400";
    default:
      return "bg-muted text-muted-foreground";
  }
}

function confidenceBadge(confidence: string) {
  if (confidence.toLowerCase() === "high")
    return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/25";
  if (confidence.toLowerCase() === "medium")
    return "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/25";
  return "bg-muted text-muted-foreground border-border";
}

function Field({
  icon,
  label,
  children,
}: {
  icon: React.ReactNode;
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground uppercase tracking-wide">
        {icon}
        {label}
      </div>
      <div className="text-sm leading-relaxed">{children}</div>
    </div>
  );
}

function CodeFix({ fixedExample }: { fixedExample: string }) {
  // fixedExample entries are separated by " | " — often "Lang: `code`"
  const parts = fixedExample.split(" | ").filter(Boolean);
  return (
    <div className="space-y-2">
      {parts.map((part, i) => (
        <div
          key={i}
          className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs leading-relaxed overflow-x-auto whitespace-pre-wrap break-words"
        >
          {part.replace(/`/g, "")}
        </div>
      ))}
    </div>
  );
}

export function MigrationGuideDialog({
  rule,
  open,
  onOpenChange,
  matchedText,
}: {
  rule: DetectionRule | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  matchedText?: string;
}) {
  if (!rule) return null;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <div className="flex flex-wrap items-center gap-2 mb-1">
            <Badge
              variant="outline"
              className={`text-[10px] ${categoryColor(rule.category)}`}
            >
              {rule.category}
            </Badge>
            <Badge
              variant="outline"
              className={`text-[10px] ${severityColor(rule.severity)}`}
            >
              {rule.severity}
            </Badge>
            <Badge
              variant="outline"
              className={`text-[10px] ${confidenceBadge(rule.detectionConfidence)}`}
            >
              {rule.detectionConfidence} confidence
            </Badge>
          </div>
          <DialogTitle className="text-xl flex items-center gap-2">
            <BookOpen className="h-5 w-5 text-emerald-600" />
            Migration Guide — {rule.name}
          </DialogTitle>
          <DialogDescription className="text-sm">
            <span className="font-semibold text-emerald-700 dark:text-emerald-400">
              Review guidance:{" "}
            </span>
            {rule.recommendation}
          </DialogDescription>
          {matchedText && (
            <div className="rounded-md border bg-muted/40 px-3 py-2 text-xs mt-1">
              <span className="font-semibold text-muted-foreground">
                Detected in your code:{" "}
              </span>
              <code className="font-mono text-foreground">{matchedText}</code>
            </div>
          )}
        </DialogHeader>

        <Tabs defaultValue="overview" className="w-full">
          <TabsList className="grid w-full grid-cols-4 mb-3">
            <TabsTrigger value="overview" className="text-xs">
              <Target className="h-3.5 w-3.5 mr-1" />
              Overview
            </TabsTrigger>
            <TabsTrigger value="fix" className="text-xs">
              <Wrench className="h-3.5 w-3.5 mr-1" />
              Fix
            </TabsTrigger>
            <TabsTrigger value="threat" className="text-xs">
              <ShieldAlert className="h-3.5 w-3.5 mr-1" />
              Threat Intel
            </TabsTrigger>
            <TabsTrigger value="compliance" className="text-xs">
              <Clock className="h-3.5 w-3.5 mr-1" />
              Compliance
            </TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="space-y-4">
            <Field icon={<Target className="h-3 w-3" />} label="Why it matters">
              <p>{rule.explanation}</p>
            </Field>
            <Separator />
            <Field
              icon={<Lightbulb className="h-3 w-3" />}
              label="Recommended replacement"
            >
              <p className="font-medium text-emerald-700 dark:text-emerald-400">
                {rule.recommendation}
              </p>
            </Field>
            <Separator />
            <Field icon={<MapPin className="h-3 w-3" />} label="Where it's commonly found">
              <p>{rule.commonLocation}</p>
            </Field>
          </TabsContent>

          <TabsContent value="fix" className="space-y-3">
            <Field
              icon={<Code2 className="h-3 w-3" />}
              label="Copy-paste ready replacement"
            >
              <span className="text-xs text-muted-foreground normal-case tracking-normal">
                Select a supported recipe after confirming the matched use.
              </span>
            </Field>
            <CodeFix fixedExample={rule.fixedExample} />
          </TabsContent>

          <TabsContent value="threat" className="space-y-4">
            <Field
              icon={<ShieldAlert className="h-3 w-3" />}
              label="Evidence limits"
            >
              <p>{rule.realWorldAttack}</p>
            </Field>
            <Separator />
            <Field
              icon={<Building2 className="h-3 w-3" />}
              label="Business risk"
            >
              <p>{rule.businessRisk}</p>
            </Field>
            <Separator />
            <Field
              icon={<MessagesSquare className="h-3 w-3" />}
              label="Technical references"
            >
              <p className="text-muted-foreground">
                {rule.communityConsensus}
              </p>
            </Field>
          </TabsContent>

          <TabsContent value="compliance" className="space-y-4">
            <Field
              icon={<Clock className="h-3 w-3" />}
              label="Migration deadline"
            >
              <p className="font-medium">{rule.migrationDeadline}</p>
            </Field>
            <Separator />
            <Field
              icon={<Target className="h-3 w-3" />}
              label="Detection confidence"
            >
              <p>
                {rule.detectionConfidence} — reliability of automated pattern
                matching for this rule.
              </p>
            </Field>
            <Separator />
            <Field icon={<BookOpen className="h-3 w-3" />} label="Standards referenced">
              <p className="text-xs text-muted-foreground">
                NIST SP 800-131A Rev. 2, NIST IR 8547 (transition to PQC),
                FIPS 140-3, FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205
                (SLH-DSA), CNSA 2.0, BSI &amp; ENISA recommendations, IETF
                RFCs, OWASP Cryptographic Storage Cheat Sheet.
              </p>
            </Field>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
