"use client";

import { useMemo, useState } from "react";
import { BookOpen, ChevronRight, Search, Layers, Gauge } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { MigrationGuideDialog } from "@/components/migration-guide-dialog";
import { type DetectionRule, DETECTION_RULES } from "@/lib/crypto-rules";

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
      return "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25";
    case "Hash":
      return "bg-violet-500/10 text-violet-700 dark:text-violet-400 border-violet-500/25";
    case "Symmetric":
      return "bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/25";
    case "Protocol":
      return "bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-500/25";
    case "Key Exchange":
      return "bg-teal-500/10 text-teal-700 dark:text-teal-400 border-teal-500/25";
    default:
      return "bg-muted text-muted-foreground border-border";
  }
}

const CATEGORIES = [
  "Hash",
  "Symmetric",
  "Asymmetric",
  "Protocol",
  "Key Exchange",
] as const;

export function KnowledgeBase() {
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState<string>("all");
  const [severity, setSeverity] = useState<string>("all");
  const [selectedRule, setSelectedRule] = useState<DetectionRule | null>(null);

  const stats = useMemo(() => {
    const byCat: Record<string, number> = {};
    const bySev: Record<string, number> = {};
    for (const r of DETECTION_RULES) {
      byCat[r.category] = (byCat[r.category] ?? 0) + 1;
      bySev[r.severity] = (bySev[r.severity] ?? 0) + 1;
    }
    return { byCat, bySev, total: DETECTION_RULES.length };
  }, []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return DETECTION_RULES.filter((r) => {
      if (category !== "all" && r.category !== category) return false;
      if (severity !== "all" && r.severity !== severity) return false;
      if (q) {
        const haystack = `${r.name} ${r.recommendation} ${r.explanation} ${r.commonLocation} ${r.realWorldAttack}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [search, category, severity]);

  const severityOrder: Record<string, number> = {
    Critical: 0,
    High: 1,
    Medium: 2,
  };
  const sorted = useMemo(
    () =>
      [...filtered].sort((a, b) => {
        const s =
          (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9);
        if (s !== 0) return s;
        return a.name.localeCompare(b.name);
      }),
    [filtered]
  );

  return (
    <div className="space-y-6">
      {/* Stats header */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Card className="shadow-sm">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-1">
              <BookOpen className="h-4 w-4 text-muted-foreground" />
              <p className="text-xs text-muted-foreground">Total Rules</p>
            </div>
            <p className="text-2xl font-bold">{stats.total}</p>
          </CardContent>
        </Card>
        <Card className="shadow-sm border-red-200 dark:border-red-900">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-1">
              <Gauge className="h-4 w-4 text-red-500" />
              <p className="text-xs text-red-600 dark:text-red-400">Critical</p>
            </div>
            <p className="text-2xl font-bold text-red-600 dark:text-red-400">
              {stats.bySev["Critical"] ?? 0}
            </p>
          </CardContent>
        </Card>
        <Card className="shadow-sm border-amber-200 dark:border-amber-900">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-1">
              <Gauge className="h-4 w-4 text-amber-500" />
              <p className="text-xs text-amber-600 dark:text-amber-400">High</p>
            </div>
            <p className="text-2xl font-bold text-amber-600 dark:text-amber-400">
              {stats.bySev["High"] ?? 0}
            </p>
          </CardContent>
        </Card>
        <Card className="shadow-sm border-sky-200 dark:border-sky-900">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-1">
              <Gauge className="h-4 w-4 text-sky-500" />
              <p className="text-xs text-sky-600 dark:text-sky-400">Medium</p>
            </div>
            <p className="text-2xl font-bold text-sky-600 dark:text-sky-400">
              {stats.bySev["Medium"] ?? 0}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <Card className="shadow-sm">
        <CardHeader className="pb-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Layers className="h-4 w-4 text-emerald-600" />
              Browse the Knowledge Base
            </CardTitle>
            <div className="flex items-center gap-2">
              <Select value={severity} onValueChange={setSeverity}>
                <SelectTrigger className="w-[130px] h-8 text-xs">
                  <SelectValue placeholder="Severity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Severity</SelectItem>
                  <SelectItem value="Critical">Critical</SelectItem>
                  <SelectItem value="High">High</SelectItem>
                  <SelectItem value="Medium">Medium</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder={`Search ${DETECTION_RULES.length} rules — try 'SHA-512', 'RSA', 'TLS'...`}
              className="pl-9"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant={category === "all" ? "default" : "outline"}
              size="sm"
              className="h-7 text-xs"
              onClick={() => setCategory("all")}
            >
              All ({stats.total})
            </Button>
            {CATEGORIES.map((c) => (
              <Button
                key={c}
                variant={category === c ? "default" : "outline"}
                size="sm"
                className="h-7 text-xs"
                onClick={() => setCategory(c)}
              >
                {c} ({stats.byCat[c] ?? 0})
              </Button>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Rules grid */}
      {sorted.length === 0 ? (
        <Card className="shadow-sm">
          <CardContent className="py-12 text-center">
            <p className="text-sm text-muted-foreground">
              No rules match your search. Try a different keyword or clear the
              filters.
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3">
          {sorted.map((rule) => (
            <Card
              key={rule.name}
              className="shadow-sm hover:shadow-md hover:border-emerald-500/40 transition-all cursor-pointer group"
              onClick={() => setSelectedRule(rule)}
            >
              <CardContent className="p-4 space-y-2.5">
                <div className="flex items-start justify-between gap-2">
                  <p className="font-semibold text-sm leading-tight">
                    {rule.name}
                  </p>
                  <ChevronRight className="h-4 w-4 text-muted-foreground shrink-0 mt-0.5 opacity-50 group-hover:opacity-100 group-hover:translate-x-0.5 transition-all" />
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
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
                    className="text-[10px] text-muted-foreground"
                  >
                    {rule.detectionConfidence} conf.
                  </Badge>
                </div>
                <p className="text-xs text-emerald-700 dark:text-emerald-400 font-medium line-clamp-1">
                  → {rule.recommendation}
                </p>
                <p className="text-xs text-muted-foreground line-clamp-2 leading-relaxed">
                  {rule.explanation}
                </p>
                <p className="text-[10px] text-muted-foreground/70 font-mono line-clamp-1 pt-1 border-t">
                  {rule.migrationDeadline}
                </p>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <p className="text-xs text-muted-foreground text-center">
        Showing {sorted.length} of {stats.total} rules — click any rule for the
        full migration guide with fixes, attack history, deadlines &amp;
        business risk.
      </p>

      <MigrationGuideDialog
        rule={selectedRule}
        open={selectedRule !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedRule(null);
        }}
      />
    </div>
  );
}
