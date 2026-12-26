"use client";

import { tlsSourceGuidance, tlsSourceSiteKey } from "@/lib/source-tls-report";
import { useState, useCallback, useEffect, useRef, useMemo, Fragment } from "react";
import {
  Shield,
  Upload,
  FileText,
  ScanSearch,
  AlertTriangle,
  AlertCircle,
  Info,
  Download,
  CheckCircle2,
  XCircle,
  ChevronDown,
  ChevronUp,
  FileCode,
  Trash2,
  Loader2,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  Atom,
  Zap,
  ArrowRight,
  FileDown,
  BarChart3,
  BookOpen,
  Clock,
  Sparkles,
  FileJson,
  Boxes,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Progress } from "@/components/ui/progress";
import { type Finding, type DetectionRule, DETECTION_RULES } from "@/lib/crypto-rules";
import type { QuantumScoreReport, Tone } from "@/lib/quantum-score";
import { MigrationGuideDialog } from "@/components/migration-guide-dialog";
import { AiAnalystDialog } from "@/components/ai-analyst-dialog";
import { catalogAnalystFinding } from "./analyst-catalog";
import { exportAsSARIF, exportAsCBOM } from "@/lib/export-formats";
import { createWebScanSession, type WebScanState } from "@/lib/web-scan-session";
import { buildWebJson, buildWebCsv, reportScope, type WebReportInput } from "@/lib/web-scan-report";
import { requestWebScan } from "@/lib/phase1-web-client";
import { UPLOAD_LIMITS } from "@/lib/web-upload-limits";
import { KnowledgeBase } from "@/components/knowledge-base";

// ======== Score v2 visuals ========
const TONE_HEX: Record<Tone, string> = {
  emerald: "#10b981",
  lime: "#84cc16",
  amber: "#f59e0b",
  orange: "#f97316",
  red: "#ef4444",
};

const TONE_TEXT: Record<Tone, string> = {
  emerald: "text-emerald-600 dark:text-emerald-400",
  lime: "text-lime-600 dark:text-lime-400",
  amber: "text-amber-600 dark:text-amber-400",
  orange: "text-orange-600 dark:text-orange-400",
  red: "text-red-600 dark:text-red-400",
};

const TONE_BG: Record<Tone, string> = {
  emerald: "bg-emerald-500",
  lime: "bg-lime-500",
  amber: "bg-amber-500",
  orange: "bg-orange-500",
  red: "bg-red-500",
};

const TONE_BORDER: Record<Tone, string> = {
  emerald: "border-emerald-200 dark:border-emerald-900",
  lime: "border-lime-200 dark:border-lime-900",
  amber: "border-amber-200 dark:border-amber-900",
  orange: "border-orange-200 dark:border-orange-900",
  red: "border-red-200 dark:border-red-900",
};

const HNDL_TONE: Record<string, Tone> = {
  Low: "emerald",
  Moderate: "lime",
  Elevated: "amber",
  Severe: "red",
};

const EFFORT_TONE: Record<string, Tone> = {
  Low: "emerald",
  Medium: "lime",
  High: "amber",
  "Very High": "red",
};

const SEVERITY_DOT: Record<string, string> = {
  Critical: "bg-red-500",
  High: "bg-amber-500",
  Medium: "bg-sky-500",
};
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
  RadialBarChart,
  RadialBar,
  PolarAngleAxis,
} from "recharts";

// ======== Types ========
interface FileEntry {
  name: string;
  size: number;
  file: File;
}

// ======== Sample Code for Demo ========
const SAMPLE_PYTHON = `import hashlib
from Crypto.Cipher import DES, AES, Blowfish
from Crypto.PublicKey import RSA
import ssl

# Weak hashing
data = b"important data"
hash_md5 = hashlib.md5(data).hexdigest()
hash_sha1 = hashlib.sha1(data).digest()

# Weak symmetric encryption
cipher_des = DES.new(b'8bytekey', DES.MODE_ECB)
cipher_3des = DES.new(b'24bytekey1234567890', DES.MODE_CBC)
cipher_rc4 = ARC4.new(b'16bytekey1234567')
cipher_blowfish = Blowfish.new(b'16bytekey1234567', Blowfish.MODE_CBC)

# Weak asymmetric
rsa_key = RSA.generate(1024)
rsa_key_2048 = RSA.generate(2048)

# Weak TLS context
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
ctx3 = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)

# Weak key exchange
ecdh_curve = P-192
`;

const SAMPLE_CONFIG = `[tls_settings]
tls_version = TLSv1.0
cipher_suite = RC4-SHA
min_protocol = SSLv3
key_exchange = DH-1024

database]
hash_algorithm = SHA-1
password_hash = MD5

crypto]
asymmetric = RSA-2048
signature = ECDSA
key_exchange = ECDH
hash = SHA-256
encryption = 3DES
`;

const SAMPLE_JAVA = `import javax.crypto.Cipher;
import java.security.Security;
import java.security.Signature;

public class CryptoConfig {
    // Weak cipher configurations
    public static Cipher getRSACipher() throws Exception {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }

    public static Cipher getDESCipher() throws Exception {
        return Cipher.getInstance("DES/ECB/PKCS5Padding");
    }

    public static Cipher get3DESCipher() throws Exception {
        return Cipher.getInstance("DESede/ECB/PKCS5Padding");
    }

    public static Signature getSignature() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }

    // SSL Context with weak protocol
    SSLContext sslContext = SSLContext.getInstance("TLSv1.1");

    // Weak key size
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(1024);
}`;

// ======== Severity Helpers ========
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

function severityIcon(severity: string) {
  switch (severity) {
    case "Critical":
      return <XCircle className="h-4 w-4 text-red-500" />;
    case "High":
      return <AlertTriangle className="h-4 w-4 text-amber-500" />;
    case "Medium":
      return <Info className="h-4 w-4 text-sky-500" />;
    default:
      return <Info className="h-4 w-4" />;
  }
}

function categoryColor(category: string) {
  switch (category) {
    case "Asymmetric": return "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400";
    case "Hash": return "bg-violet-500/10 text-violet-700 dark:text-violet-400";
    case "Symmetric": return "bg-rose-500/10 text-rose-700 dark:text-rose-400";
    case "Protocol": return "bg-orange-500/10 text-orange-700 dark:text-orange-400";
    case "Key Exchange": return "bg-teal-500/10 text-teal-700 dark:text-teal-400";
    default: return "bg-muted text-muted-foreground";
  }
}

// ======== Export Helpers ========
function exportAsJSON(result: WebReportInput) {
  const data = JSON.stringify(buildWebJson(result), null, 2);
  const blob = new Blob([data], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "quantumsafe-scan-report.json";
  a.click();
  URL.revokeObjectURL(url);
}

function exportAsCSV(result: WebReportInput) {
  const csv = buildWebCsv(result);
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "quantumsafe-scan-report.csv";
  a.click();
  URL.revokeObjectURL(url);
}

// ======== Score v2 Dashboard ========
function ScoreDashboard({ readiness }: { readiness: QuantumScoreReport }) {
  const tone = readiness.tone;
  const gaugeData = [{ name: "score", value: readiness.score, fill: TONE_HEX[tone] }];

  return (
    <Card className={`shadow-sm ${TONE_BORDER[tone]}`}>
      <CardContent className="p-4 sm:p-6">
        <div className="flex flex-col lg:flex-row gap-6">
          {/* Gauge */}
          <div className="relative shrink-0 mx-auto lg:mx-0 w-[180px] h-[180px]">
            <ResponsiveContainer width="100%" height="100%">
              <RadialBarChart
                data={gaugeData}
                innerRadius="76%"
                outerRadius="100%"
                startAngle={90}
                endAngle={-270}
              >
                <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
                <RadialBar background={{ fill: "var(--muted)" }} dataKey="value" cornerRadius={14} />
              </RadialBarChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span className={`text-4xl font-bold tabular-nums ${TONE_TEXT[tone]}`}>
                {readiness.score}
              </span>
              <span className="text-[10px] uppercase tracking-wider text-muted-foreground">
                out of 100
              </span>
              <Badge className={`mt-1 ${TONE_BG[tone]} text-white border-0`}>
                Grade {readiness.grade}
              </Badge>
            </div>
          </div>

          {/* Level, advice & factor breakdown */}
          <div className="flex-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <p className="text-sm font-semibold">Detected-Pattern Score</p>
              <p className="text-xs text-muted-foreground">A score for matched patterns within the stated scan modes, not a protection rating.</p>
              <Badge variant="outline" className={TONE_TEXT[tone] + " " + TONE_BORDER[tone]}>
                {readiness.level}
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground mb-3 leading-relaxed">
              {readiness.advice}
            </p>
            <div className="space-y-2">
              {readiness.factors.map((factor) => (
                <div key={factor.key} className="group">
                  <div className="flex items-center justify-between text-xs mb-0.5">
                    <span className="font-medium">
                      {factor.label}
                      <span className="text-muted-foreground font-normal ml-1.5">
                        · {Math.round(factor.weight * 100)}% weight
                      </span>
                    </span>
                    <span className="tabular-nums text-muted-foreground">
                      {factor.score}/100
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${TONE_BG[tone]}`}
                      style={{ width: `${factor.score}%`, opacity: 0.45 + 0.55 * (factor.score / 100) }}
                    />
                  </div>
                  <p className="text-[11px] text-muted-foreground mt-0.5 leading-snug">
                    {factor.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Risk posture chips */}
        <div className="grid sm:grid-cols-3 gap-3 mt-5">
          <div className={`rounded-lg border p-3 ${TONE_BORDER[HNDL_TONE[readiness.hndl.level] ?? "amber"]}`}>
            <div className="flex items-center gap-1.5 mb-1">
              <Clock className={`h-3.5 w-3.5 ${TONE_TEXT[HNDL_TONE[readiness.hndl.level] ?? "amber"]}`} />
              <p className="text-xs font-semibold">HNDL Exposure</p>
              <Badge variant="secondary" className="ml-auto text-[10px] px-1.5 py-0">
                {readiness.hndl.level}
              </Badge>
            </div>
            <p className="text-[11px] text-muted-foreground leading-snug">{readiness.hndl.note}</p>
          </div>

          <div className={`rounded-lg border p-3 ${TONE_BORDER[EFFORT_TONE[readiness.effort.level] ?? "amber"]}`}>
            <div className="flex items-center gap-1.5 mb-1">
              <Zap className={`h-3.5 w-3.5 ${TONE_TEXT[EFFORT_TONE[readiness.effort.level] ?? "amber"]}`} />
              <p className="text-xs font-semibold">Migration Effort</p>
              <Badge variant="secondary" className="ml-auto text-[10px] px-1.5 py-0">
                {readiness.effort.level}
              </Badge>
            </div>
            <p className="text-[11px] text-muted-foreground leading-snug">{readiness.effort.note}</p>
          </div>

          <div className={`rounded-lg border p-3 ${TONE_BORDER[readiness.urgency.earliestDeadlineYear !== null && readiness.urgency.earliestDeadlineYear - new Date().getFullYear() <= 0 ? "red" : "amber"]}`}>
            <div className="flex items-center gap-1.5 mb-1">
              <AlertTriangle className={`h-3.5 w-3.5 ${TONE_TEXT[readiness.urgency.earliestDeadlineYear !== null && readiness.urgency.earliestDeadlineYear - new Date().getFullYear() <= 0 ? "red" : "amber"]}`} />
              <p className="text-xs font-semibold">Earliest Deadline</p>
              {readiness.urgency.earliestDeadlineYear && (
                <Badge variant="secondary" className="ml-auto text-[10px] px-1.5 py-0">
                  {readiness.urgency.earliestDeadlineYear}
                </Badge>
              )}
            </div>
            <p className="text-[11px] text-muted-foreground leading-snug line-clamp-3">
              {readiness.urgency.note}
            </p>
          </div>
        </div>

        {/* Top risks + PQC signals */}
        <div className="grid sm:grid-cols-2 gap-3 mt-3">
          {readiness.topRisks.length > 0 && (
            <div className="rounded-lg border p-3">
              <p className="text-xs font-semibold mb-2 flex items-center gap-1.5">
                <Shield className="h-3.5 w-3.5 text-muted-foreground" /> Top migration priorities
              </p>
              <div className="space-y-1.5">
                {readiness.topRisks.map((risk) => (
                  <div key={risk.name} className="flex items-center gap-2 text-[11px]">
                    <span className={`h-2 w-2 rounded-full shrink-0 ${SEVERITY_DOT[risk.severity] ?? "bg-muted-foreground"}`} />
                    <span className="font-medium">{risk.name}</span>
                    <span className="text-muted-foreground truncate">
                      ×{risk.occurrences} · {risk.category}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
          {readiness.pqcSignals.length > 0 && (
            <div className="rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-500/5 p-3">
              <p className="text-xs font-semibold mb-2 flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                <Atom className="h-3.5 w-3.5" /> Unverified PQC text references
              </p>
              <div className="flex flex-wrap gap-1.5">
                {readiness.pqcSignals.slice(0, 8).map((signal) => (
                  <Badge key={signal} variant="outline" className="text-[10px] border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-400">
                    {signal}
                  </Badge>
                ))}
              </div>
              <p className="mt-2 text-[11px] text-muted-foreground">
                Matches may be comments, TODOs, examples or strings. They add no readiness score credit.
              </p>
            </div>
          )}
        </div>

        {/* Category risk breakdown */}
        {readiness.byCategory.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5">
            {readiness.byCategory.map((cat) => (
              <Badge
                key={cat.category}
                variant="secondary"
                className="text-[10px] font-normal"
                title={`${cat.findings} findings · ${cat.uniqueAlgorithms} algorithms · ${cat.riskPoints} risk points`}
              >
                {cat.category}: {cat.findings} finding{cat.findings === 1 ? "" : "s"} / {cat.riskPoints} risk pts
              </Badge>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ======== Main Component ========
function SortHeader({ column, children, className, sortColumn, sortDirection, onSort }: {
  column: string;
  children: React.ReactNode;
  className?: string;
  sortColumn: string;
  sortDirection: "asc" | "desc";
  onSort: (column: string) => void;
}) {
  const isActive = sortColumn === column;
  return (
    <TableHead
      className={`text-xs cursor-pointer select-none hover:text-foreground transition-colors ${className ?? ""}`}
      onClick={() => onSort(column)}
    >
      <div className="flex items-center gap-1">
        {children}
        {isActive ? (
          sortDirection === "asc" ? (
            <ArrowUp className="h-3 w-3" />
          ) : (
            <ArrowDown className="h-3 w-3" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 opacity-40" />
        )}
      </div>
    </TableHead>
  );
}

export default function HomePage() {
  const [textInput, setTextInput] = useState("");
  const [files, setFiles] = useState<FileEntry[]>([]);
  const [scan, setScan] = useState<WebScanState<WebReportInput>>({ phase: "idle" });
  const [scanSession] = useState(() => createWebScanSession<WebReportInput>(setScan));
  const isScanning = scan.phase === "pending";
  const [staticTls,setStaticTls]=useState(false);
  const result = scan.phase === "complete" ? scan.result : null;
  const error = scan.phase === "error" ? scan.message : null;
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);
  const [filterSeverity, setFilterSeverity] = useState<string>("all");
  const [filterCategory, setFilterCategory] = useState<string>("all");
  const [activeTab, setActiveTab] = useState<string>("upload");
  const [sortColumn, setSortColumn] = useState<string>("line");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("asc");
  const [view, setView] = useState<"scanner" | "knowledge">("scanner");
  const [guideRule, setGuideRule] = useState<DetectionRule | null>(null);
  const [guideMatchedText, setGuideMatchedText] = useState<string | undefined>(undefined);
  const [analystFinding, setAnalystFinding] = useState<Finding | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => () => scanSession.dispose(), [scanSession]);

  const clearFindingViews = useCallback(() => {
    setExpandedFinding(null);
    setGuideRule(null);
    setGuideMatchedText(undefined);
    setAnalystFinding(null);
  }, []);

  const invalidateScan = useCallback(() => {
    scanSession.invalidate();
    clearFindingViews();
  }, [scanSession, clearFindingViews]);

  const cancelScan = useCallback(() => {
    scanSession.cancel();
  }, [scanSession]);

  const editText = useCallback((value: string) => {
    invalidateScan();
    setTextInput(value);
  }, [invalidateScan]);

  const changeTab = useCallback((value: string) => {
    if (value === activeTab) return;
    invalidateScan();
    setActiveTab(value);
  }, [activeTab, invalidateScan]);

  const addFiles = useCallback((incoming: FileList | null) => {
    if (!incoming?.length) return;
    const newFiles: FileEntry[] = Array.from(incoming).map((file) => ({
      name: file.name,
      size: file.size,
      file,
    }));
    invalidateScan();
    setFiles((previous) => [...previous, ...newFiles]);
  }, [invalidateScan]);

  const handleFileChange = useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
    addFiles(event.currentTarget.files);
    // Reset input so the same file can be re-selected.
    event.currentTarget.value = "";
  }, [addFiles]);

  const removeFile = useCallback((index: number) => {
    invalidateScan();
    setFiles((previous) => previous.filter((_, i) => i !== index));
  }, [invalidateScan]);

  const clearFiles = useCallback(() => {
    invalidateScan();
    setFiles([]);
  }, [invalidateScan]);

  const clearAll = useCallback(() => {
    invalidateScan();
    setFiles([]);
    setTextInput("");
  }, [invalidateScan]);

  const loadSample = useCallback((sample: string) => {
    invalidateScan();
    setTextInput(sample);
    setActiveTab("text");
  }, [invalidateScan]);

  const handleScan = useCallback(async () => {
    clearFindingViews();
    await scanSession.run(signal => requestWebScan({
      text: textInput, files: files.map(entry => entry.file), staticTls,
    }, signal));
  }, [scanSession, clearFindingViews, textInput, files, staticTls]);

  // Adjacent source is not safe to transmit: a finding can sit near AES
  // material unrelated to its own match. Send only a canonical catalog entry.
  const openAnalyst = useCallback((finding: Finding) => {
    const catalogFinding = catalogAnalystFinding(finding);
    if (catalogFinding) setAnalystFinding(catalogFinding);
  }, []);

  const handleSort = useCallback(
    (column: string) => {
      if (sortColumn === column) {
        setSortDirection((d) => (d === "asc" ? "desc" : "asc"));
      } else {
        setSortColumn(column);
        setSortDirection("asc");
      }
    },
    [sortColumn]
  );

  const severityOrder: Record<string, number> = { Critical: 0, High: 1, Medium: 2 };

  const filteredFindings = result
    ? result.findings
        .filter((f) => {
          if (filterSeverity !== "all" && f.rule.severity !== filterSeverity)
            return false;
          if (filterCategory !== "all" && f.rule.category !== filterCategory)
            return false;
          return true;
        })
        .sort((a, b) => {
          let cmp = 0;
          switch (sortColumn) {
            case "line":
              cmp = a.line - b.line;
              break;
            case "file":
              cmp = a.file.localeCompare(b.file);
              break;
            case "algorithm":
              cmp = a.rule.name.localeCompare(b.rule.name);
              break;
            case "category":
              cmp = a.rule.category.localeCompare(b.rule.category);
              break;
            case "severity":
              cmp = (severityOrder[a.rule.severity] ?? 9) - (severityOrder[b.rule.severity] ?? 9);
              break;
            case "recommendation":
              cmp = a.rule.recommendation.localeCompare(b.rule.recommendation);
              break;
          }
          return sortDirection === "asc" ? cmp : -cmp;
        })
    : [];

  const totalRules = DETECTION_RULES.length;

  // ======== Chart Data ========
  const severityData = useMemo(() => {
    if (!result) return [];
    const s = result.summary;
    return [
      { name: "Critical", value: s.critical, fill: "#ef4444" },
      { name: "High", value: s.high, fill: "#f59e0b" },
      { name: "Medium", value: s.medium, fill: "#0ea5e9" },
    ].filter((d) => d.value > 0);
  }, [result]);

  const categoryData = useMemo(() => {
    if (!result) return [];
    const counts: Record<string, number> = {};
    result.findings.forEach((f) => {
      counts[f.rule.category] = (counts[f.rule.category] || 0) + 1;
    });
    const colorMap: Record<string, string> = {
      Asymmetric: "#10b981",
      Hash: "#8b5cf6",
      Symmetric: "#f43f5e",
      Protocol: "#f97316",
      "Key Exchange": "#14b8a6",
    };
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .map(([name, value]) => ({
        name,
        value,
        fill: colorMap[name] || "#94a3b8",
      }));
  }, [result]);

  const topAlgorithmsData = useMemo(() => {
    if (!result) return [];
    const counts: Record<string, number> = {};
    result.findings.forEach((f) => {
      counts[f.rule.name] = (counts[f.rule.name] || 0) + 1;
    });
    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name, count]) => ({ name, count }));
  }, [result]);

  const exportAsPDF = useCallback(() => {
    window.print();
  }, []);

  const coverageScope = useMemo(() => result ? reportScope(result) : null, [result]);

  const CHART_COLORS_SEVERITY = ["#ef4444", "#f59e0b", "#0ea5e9"];

  return (
    <div className="min-h-screen flex flex-col bg-gradient-to-b from-slate-50 to-white dark:from-slate-950 dark:to-slate-900">
      {/* Header */}
      <header className="border-b border-border/60 bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm sticky top-0 z-50">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="h-10 w-10 shrink-0 rounded-xl bg-gradient-to-br from-emerald-600 to-teal-700 flex items-center justify-center shadow-lg shadow-emerald-500/20">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <div className="min-w-0">
              <h1 className="text-lg font-bold tracking-tight leading-none truncate">
                QuantumSafe Scanner
              </h1>
              <p className="text-xs text-muted-foreground mt-0.5 truncate">
                AI for Secure and Intelligent Enterprises
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center rounded-lg border bg-muted/40 p-0.5">
              <Button
                variant={view === "scanner" ? "default" : "ghost"}
                size="sm"
                className={`h-7 text-xs ${view === "scanner" ? "bg-gradient-to-r from-emerald-600 to-teal-600 text-white" : ""}`}
                onClick={() => setView("scanner")}
              >
                <ScanSearch className="h-3 w-3 mr-1" />
                Scanner
              </Button>
              <Button
                variant={view === "knowledge" ? "default" : "ghost"}
                size="sm"
                className={`h-7 text-xs ${view === "knowledge" ? "bg-gradient-to-r from-emerald-600 to-teal-600 text-white" : ""}`}
                onClick={() => setView("knowledge")}
              >
                <BookOpen className="h-3 w-3 mr-1" />
                Knowledge Base
              </Button>
            </div>
            <Badge
              variant="outline"
              className="text-xs font-mono border-emerald-500/30 text-emerald-600 dark:text-emerald-400 hidden sm:inline-flex"
            >
              <Atom className="h-3 w-3 mr-1" />
              {totalRules} rules
            </Badge>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl mx-auto w-full px-4 sm:px-6 py-6 sm:py-8 space-y-6">
        {/* Print-only report header */}
        <div className="hidden print:block mb-6">
          <h1 className="text-2xl font-bold">QuantumSafe Scanner — Scan Report</h1>
          <p className="text-sm text-gray-500 mt-1">
            Generated: <span suppressHydrationWarning>{new Date().toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", hour: "2-digit", minute: "2-digit" })}</span>
          </p>
          <hr className="mt-3 border-gray-300" />
        </div>

        {view === "knowledge" ? (
          <KnowledgeBase />
        ) : (
          <>
        {/* Hero Section */}
        <section className="no-print text-center space-y-3 py-4 sm:py-6">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-700 dark:text-emerald-400 text-xs font-medium">
            <Zap className="h-3 w-3" />
            AI for Secure and Intelligent Enterprises
          </div>
          <h2 className="text-2xl sm:text-3xl md:text-4xl font-bold tracking-tight">
            Scan for Weak Cryptography{" "}
            <span className="bg-gradient-to-r from-emerald-600 to-teal-600 bg-clip-text text-transparent">
              Before Quantum Breaks It
            </span>
          </h2>
          <p className="text-muted-foreground max-w-2xl mx-auto text-sm sm:text-base">
            Upload source code, configuration files, or paste text to detect
            vulnerable cryptographic algorithms and get actionable quantum-safe
            migration recommendations based on NIST standards.
          </p>
        </section>

        {/* Input Section */}
        <Card className="shadow-sm no-print">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileText className="h-5 w-5 text-muted-foreground" />
                <CardTitle className="text-base">Input</CardTitle>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-xs text-muted-foreground hidden sm:inline">
                  Load sample:
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  className="text-xs h-7"
                  onClick={() => loadSample(SAMPLE_PYTHON)}
                >
                  <FileCode className="h-3 w-3 mr-1" />
                  Python
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="text-xs h-7"
                  onClick={() => loadSample(SAMPLE_CONFIG)}
                >
                  <FileCode className="h-3 w-3 mr-1" />
                  Config
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="text-xs h-7"
                  onClick={() => loadSample(SAMPLE_JAVA)}
                >
                  <FileCode className="h-3 w-3 mr-1" />
                  Java
                </Button>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <Tabs
              value={activeTab}
              onValueChange={changeTab}
              className="w-full"
            >
              <TabsList className="grid w-full grid-cols-2 mb-4">
                <TabsTrigger value="upload" className="text-xs sm:text-sm">
                  <Upload className="h-3.5 w-3.5 mr-1.5" />
                  Upload Files
                </TabsTrigger>
                <TabsTrigger value="text" className="text-xs sm:text-sm">
                  <FileText className="h-3.5 w-3.5 mr-1.5" />
                  Paste Text
                </TabsTrigger>
              </TabsList>

              <TabsContent value="upload" className="space-y-4">
                {/* Drop zone */}
                <div
                  className="border-2 border-dashed border-border rounded-lg p-6 sm:p-8 text-center cursor-pointer hover:border-emerald-500/50 hover:bg-emerald-500/5 transition-colors"
                  onClick={() => fileInputRef.current?.click()}
                  onDragOver={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    addFiles(e.dataTransfer.files);
                  }}
                >
                  <Upload className="h-8 w-8 mx-auto text-muted-foreground mb-3" />
                  <p className="text-sm font-medium">
                    Drag & drop files here, or click to browse
                  </p>
                  <p className="text-xs text-muted-foreground mt-1">
                    Supports .py, .js, .java, .c, .conf, .pem, .txt, and more
                  </p>
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    accept=".py,.js,.java,.c,.cpp,.h,.conf,.pem,.txt,.cfg,.ini,.yaml,.yml,.json,.xml,.go,.rs,.rb,.php,.ts,.tsx,.jsx,.env,.properties"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </div>

                {/* File list */}
                {files.length > 0 && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <p className="text-sm font-medium">
                        {files.length} file{files.length > 1 ? "s" : ""} selected
                      </p>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-xs text-destructive hover:text-destructive h-7"
                        onClick={clearFiles}
                      >
                        <Trash2 className="h-3 w-3 mr-1" />
                        Clear all
                      </Button>
                    </div>
                    <div className="max-h-40 overflow-y-auto space-y-1.5 rounded-md border p-2">
                      {files.map((f, i) => (
                        <div
                          key={`${f.name}-${i}`}
                          className="flex items-center justify-between py-1.5 px-2 rounded-md bg-muted/50 text-sm"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <FileCode className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                            <span className="truncate text-xs font-mono">
                              {f.name}
                            </span>
                            <span className="text-xs text-muted-foreground shrink-0">
                              ({(f.size / 1024).toFixed(1)} KB)
                            </span>
                          </div>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-6 w-6 p-0 shrink-0"
                            onClick={() => removeFile(i)}
                          >
                            <XCircle className="h-3.5 w-3.5 text-muted-foreground" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </TabsContent>

              <TabsContent value="text">
                <Textarea
                  placeholder={`Paste your code, configuration, or any text containing cryptographic algorithm references here...\n\nExample:\n  cipher = DES.new(key)\n  hash = hashlib.md5(data)\n  ssl_context = SSLContext(TLSv1.0)`}
                  className="min-h-[200px] font-mono text-sm"
                  value={textInput}
                  onChange={(e) => editText(e.target.value)}
                />
              </TabsContent>
            </Tabs>

            <label className="mt-4 flex items-center gap-2 text-sm">
              <input type="checkbox" checked={staticTls} onChange={event=>{
                setStaticTls(event.target.checked);invalidateScan();
              }} />
              Include single-file static TLS analysis for JavaScript and TypeScript uploads
            </label>
            <p className="mt-2 text-xs text-muted-foreground">
              Up to {UPLOAD_LIMITS.fileCount} files, {UPLOAD_LIMITS.fileBytes / 1024 / 1024} MiB per file,
              {" "}{UPLOAD_LIMITS.aggregateFileBytes / 1024 / 1024} MiB across files and {UPLOAD_LIMITS.textBytes / 1024} KiB of UTF-8 pasted text.
              Static TLS uploads have an additional {UPLOAD_LIMITS.tlsFileBytes / 1024} KiB eligible-file and
              {" "}{UPLOAD_LIMITS.tlsAggregateFileBytes / 1024 / 1024} MiB eligible-total limit.
              The server also checks the complete request size and up to {UPLOAD_LIMITS.logicalLineCount.toLocaleString("en-US")} logical lines across inputs.
            </p>
            {/* Action buttons */}
            <div className="flex items-center gap-3 mt-4" aria-busy={isScanning}>
              <Button
                onClick={handleScan}
                disabled={isScanning || (!textInput.trim() && files.length === 0)}
                className="bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-700 hover:to-teal-700 text-white shadow-lg shadow-emerald-500/20"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    Scanning...
                  </>
                ) : (
                  <>
                    <ScanSearch className="h-4 w-4 mr-2" />
                    Scan for Weak Crypto
                  </>
                )}
              </Button>
              {isScanning && <Button variant="outline" onClick={cancelScan}>Cancel scan</Button>}
              <Button variant="outline" onClick={clearAll}>
                <Trash2 className="h-4 w-4 mr-2" />
                Clear
              </Button>
            </div>

            {error && (
              <div role="alert" className="mt-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 dark:border-red-800 dark:bg-red-950/50 p-3">
                <AlertCircle className="h-4 w-4 text-red-500 mt-0.5 shrink-0" />
                <p className="text-sm text-red-700 dark:text-red-400">{error}</p>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Results Section */}
        {result && coverageScope && (
          <div className="space-y-4 animate-in fade-in-0 slide-in-from-bottom-4 duration-500">
            <div role="status" className="rounded-md border border-border bg-muted/30 p-4 text-sm">
              <p className="font-semibold">
                {coverageScope.status === "complete" ? "Complete within scan mode" :
                  coverageScope.status === "partial" ? "Partial scan" : "Coverage unknown"}
              </p>
              <p className="mt-1">{coverageScope.message}</p>
              <p className="mt-1">Pasted text is regex-only. JavaScript and TypeScript uploads can include bounded AES evidence when syntax analysis succeeds. Browser scans do not inspect Python AES operations.
                Use the CLI with Python syntax enabled for bounded Python AES inventory.</p>
              {coverageScope.coverage && <p className="mt-1">
                {coverageScope.coverage.inputsScanned} of {coverageScope.coverage.inputsAttempted} inputs scanned
                {" · "}{coverageScope.coverage.omittedLines} known omitted lines
                {" · "}{coverageScope.entryModes.join(", ")}
              </p>}
              {coverageScope.reasonCodes.length > 0 &&
                <p className="mt-1">Coverage reasons: {coverageScope.reasonCodes.join(", ")}</p>}
            </div>
            {coverageScope.sourceTls && <section aria-label="Static TLS configuration" className="rounded-md border p-4 text-sm">
              <h2 className="font-semibold">Static TLS configuration</h2>
              <p>JavaScript and TypeScript uploads only, analyzed as separate files. The browser does not resolve imports between files or combine them into a project. No Python, pasted text, certificates, deployment, or runtime verification.</p>
              <p>Coverage: {coverageScope.sourceTls.coverage.node.mode}
                {coverageScope.sourceTls.coverage.node.reasons.length > 0 && ": " + coverageScope.sourceTls.coverage.node.reasons.join(", ")}</p>
              {coverageScope.sourceTls.observations.length === 0 ? <p>No observations in this scope.</p> :
                <ul className="list-disc pl-5">{coverageScope.sourceTls.observations.map(row=>
                  <li key={tlsSourceSiteKey(row)}>
                    <span className="font-medium">Input {row.input}:{row.line}:{row.column} {row.consumer}</span>
                    {row.invocation && <>{" · called at "}{row.invocation.line}:{row.invocation.column}</>}
                    {" · "}{row.role}{" · "}{row.confidence}<br/>
                    {row.settings.map(setting=>setting.name + "=" + setting.value).join(", ")}<br/>
                    {tlsSourceGuidance(row)}
                  </li>)}</ul>}
            </section>}
            <div className="flex items-center gap-2 flex-wrap no-print" aria-label="Export scan report">
              <Button variant="outline" size="sm" onClick={() => scanSession.withCurrentResult(result, exportAsJSON)}><Download className="h-3 w-3 mr-1" />JSON</Button>
              <Button variant="outline" size="sm" onClick={() => scanSession.withCurrentResult(result, exportAsCSV)}><Download className="h-3 w-3 mr-1" />CSV</Button>
              <Button variant="outline" size="sm" onClick={() => scanSession.withCurrentResult(result, exportAsPDF)}><FileDown className="h-3 w-3 mr-1" />PDF</Button>
              <Button variant="outline" size="sm" onClick={() => scanSession.withCurrentResult(result, exportAsSARIF)}><FileJson className="h-3 w-3 mr-1" />SARIF</Button>
              <Button variant="outline" size="sm" onClick={() => scanSession.withCurrentResult(result, exportAsCBOM)}><Boxes className="h-3 w-3 mr-1" />CBOM</Button>
            </div>
            {/* Summary Cards */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <Card className="shadow-sm">
                <CardContent className="p-4">
                  <div className="flex items-center gap-2 mb-1">
                    <ScanSearch className="h-4 w-4 text-muted-foreground" />
                    <p className="text-xs text-muted-foreground">
                      Inputs Scanned
                    </p>
                  </div>
                  <p className="text-2xl font-bold">
                    {coverageScope.coverage?.inputsScanned ?? "Unknown"}
                  </p>
                </CardContent>
              </Card>

              <Card className="shadow-sm border-red-200 dark:border-red-900">
                <CardContent className="p-4">
                  <div className="flex items-center gap-2 mb-1">
                    <XCircle className="h-4 w-4 text-red-500" />
                    <p className="text-xs text-red-600 dark:text-red-400">
                      Critical
                    </p>
                  </div>
                  <p className="text-2xl font-bold text-red-600 dark:text-red-400">
                    {result.summary.critical}
                  </p>
                </CardContent>
              </Card>

              <Card className="shadow-sm border-amber-200 dark:border-amber-900">
                <CardContent className="p-4">
                  <div className="flex items-center gap-2 mb-1">
                    <AlertTriangle className="h-4 w-4 text-amber-500" />
                    <p className="text-xs text-amber-600 dark:text-amber-400">
                      High
                    </p>
                  </div>
                  <p className="text-2xl font-bold text-amber-600 dark:text-amber-400">
                    {result.summary.high}
                  </p>
                </CardContent>
              </Card>

              <Card className="shadow-sm border-sky-200 dark:border-sky-900">
                <CardContent className="p-4">
                  <div className="flex items-center gap-2 mb-1">
                    <Info className="h-4 w-4 text-sky-500" />
                    <p className="text-xs text-sky-600 dark:text-sky-400">
                      Medium
                    </p>
                  </div>
                  <p className="text-2xl font-bold text-sky-600 dark:text-sky-400">
                    {result.summary.medium}
                  </p>
                </CardContent>
              </Card>
            </div>

            {/* Quantum Readiness Score v2 */}
            {coverageScope.readiness && <ScoreDashboard readiness={coverageScope.readiness} />}

            {/* Quantum Readiness Dashboard */}
            {result.summary.totalFindings > 0 && (
              <div className="space-y-4">
                <div className="flex items-center gap-2">
                  <BarChart3 className="h-5 w-5 text-emerald-600" />
                  <h3 className="text-base font-semibold">Detected Findings Dashboard</h3>
                </div>
                <div className="grid sm:grid-cols-3 gap-4">
                  {/* Severity Donut */}
                  <Card className="shadow-sm">
                    <CardHeader className="pb-1 pt-4 px-4">
                      <CardTitle className="text-xs font-medium text-muted-foreground">Severity Distribution</CardTitle>
                    </CardHeader>
                    <CardContent className="px-4 pb-4">
                      <ResponsiveContainer width="100%" height={220}>
                        <PieChart>
                          <Pie
                            data={severityData}
                            cx="50%"
                            cy="50%"
                            innerRadius={55}
                            outerRadius={85}
                            paddingAngle={3}
                            dataKey="value"
                            stroke="none"
                          >
                            {severityData.map((entry, index) => (
                              <Cell key={`sev-${index}`} fill={entry.fill} />
                            ))}
                          </Pie>
                          <Tooltip
                            contentStyle={{
                              fontSize: 12,
                              borderRadius: 8,
                              border: "1px solid #e2e8f0",
                              boxShadow: "0 2px 8px rgba(0,0,0,0.08)",
                            }}
                            formatter={(value: number, name: string) => [
                              `${value} finding${value !== 1 ? "s" : ""}`,
                              name,
                            ]}
                          />
                          <Legend
                            iconType="circle"
                            iconSize={8}
                            wrapperStyle={{ fontSize: 12 }}
                          />
                        </PieChart>
                      </ResponsiveContainer>
                    </CardContent>
                  </Card>

                  {/* Category Bar Chart */}
                  <Card className="shadow-sm">
                    <CardHeader className="pb-1 pt-4 px-4">
                      <CardTitle className="text-xs font-medium text-muted-foreground">Category Breakdown</CardTitle>
                    </CardHeader>
                    <CardContent className="px-4 pb-4">
                      <ResponsiveContainer width="100%" height={220}>
                        <BarChart data={categoryData} margin={{ top: 5, right: 10, left: -10, bottom: 5 }}>
                          <XAxis
                            dataKey="name"
                            tick={{ fontSize: 10 }}
                            axisLine={{ stroke: "#e2e8f0" }}
                            tickLine={false}
                          />
                          <YAxis
                            tick={{ fontSize: 10 }}
                            axisLine={false}
                            tickLine={false}
                            allowDecimals={false}
                          />
                          <Tooltip
                            contentStyle={{
                              fontSize: 12,
                              borderRadius: 8,
                              border: "1px solid #e2e8f0",
                              boxShadow: "0 2px 8px rgba(0,0,0,0.08)",
                            }}
                            formatter={(value: number) => [
                              `${value} finding${value !== 1 ? "s" : ""}`,
                              "Count",
                            ]}
                          />
                          <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                            {categoryData.map((entry, index) => (
                              <Cell key={`cat-${index}`} fill={entry.fill} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </CardContent>
                  </Card>

                  {/* Top 5 Algorithms Horizontal Bar */}
                  <Card className="shadow-sm">
                    <CardHeader className="pb-1 pt-4 px-4">
                      <CardTitle className="text-xs font-medium text-muted-foreground">Top 5 Weak Algorithms</CardTitle>
                    </CardHeader>
                    <CardContent className="px-4 pb-4">
                      <ResponsiveContainer width="100%" height={220}>
                        <BarChart
                          data={topAlgorithmsData}
                          layout="vertical"
                          margin={{ top: 5, right: 20, left: 10, bottom: 5 }}
                        >
                          <XAxis
                            type="number"
                            tick={{ fontSize: 10 }}
                            axisLine={false}
                            tickLine={false}
                            allowDecimals={false}
                          />
                          <YAxis
                            dataKey="name"
                            type="category"
                            tick={{ fontSize: 10 }}
                            axisLine={false}
                            tickLine={false}
                            width={80}
                          />
                          <Tooltip
                            contentStyle={{
                              fontSize: 12,
                              borderRadius: 8,
                              border: "1px solid #e2e8f0",
                              boxShadow: "0 2px 8px rgba(0,0,0,0.08)",
                            }}
                            formatter={(value: number) => [
                              `${value} occurrence${value !== 1 ? "s" : ""}`,
                              "Count",
                            ]}
                          />
                          <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                            {topAlgorithmsData.map((_, index) => (
                              <Cell
                                key={`algo-${index}`}
                                fill={CHART_COLORS_SEVERITY[index % CHART_COLORS_SEVERITY.length]}
                              />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </CardContent>
                  </Card>
                </div>
              </div>
            )}

            {/* Unique Algorithms Found */}
            {result.summary.uniqueAlgorithms.length > 0 && (
              <Card className="shadow-sm">
                <CardHeader className="pb-2 pt-4 px-4">
                  <CardTitle className="text-sm">Algorithms Detected</CardTitle>
                </CardHeader>
                <CardContent className="px-4 pb-4">
                  <div className="flex flex-wrap gap-2">
                    {result.summary.uniqueAlgorithms.map((algo) => {
                      const rule = DETECTION_RULES.find(
                        (r) => r.name === algo
                      );
                      return (
                        <Badge
                          key={algo}
                          variant="outline"
                          className={`text-xs ${rule ? severityColor(rule.severity) : ""}`}
                        >
                          {algo}
                        </Badge>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Findings Table */}
            {result.summary.totalFindings > 0 ? (
              <Card className="shadow-sm">
                <CardHeader className="pb-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <CardTitle className="text-base">
                      Findings ({filteredFindings.length})
                    </CardTitle>
                    <div className="flex items-center gap-2 flex-wrap no-print">
                      <Select
                        value={filterSeverity}
                        onValueChange={setFilterSeverity}
                      >
                        <SelectTrigger className="w-[130px] h-8 text-xs">
                          <SelectValue placeholder="Severity" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">All Severity</SelectItem>
                          <SelectItem value="Critical">
                            Critical
                          </SelectItem>
                          <SelectItem value="High">High</SelectItem>
                          <SelectItem value="Medium">Medium</SelectItem>
                        </SelectContent>
                      </Select>
                      <Select
                        value={filterCategory}
                        onValueChange={setFilterCategory}
                      >
                        <SelectTrigger className="w-[140px] h-8 text-xs">
                          <SelectValue placeholder="Category" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="all">All Categories</SelectItem>
                          <SelectItem value="Asymmetric">
                            Asymmetric
                          </SelectItem>
                          <SelectItem value="Hash">Hash</SelectItem>
                          <SelectItem value="Symmetric">
                            Symmetric
                          </SelectItem>
                          <SelectItem value="Protocol">
                            Protocol
                          </SelectItem>
                          <SelectItem value="Key Exchange">
                            Key Exchange
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="rounded-md border overflow-hidden">
                    <Table>
                      <TableHeader>
                        <TableRow className="bg-muted/50">
                          <SortHeader sortColumn={sortColumn} sortDirection={sortDirection} onSort={handleSort} column="line" className="w-[80px]">Line</SortHeader>
                          <SortHeader sortColumn={sortColumn} sortDirection={sortDirection} onSort={handleSort} column="file" className="w-[120px]">File</SortHeader>
                          <SortHeader sortColumn={sortColumn} sortDirection={sortDirection} onSort={handleSort} column="algorithm" className="w-[110px]">Algorithm</SortHeader>
                          <SortHeader sortColumn={sortColumn} sortDirection={sortDirection} onSort={handleSort} column="category" className="w-[100px]">Category</SortHeader>
                          <SortHeader sortColumn={sortColumn} sortDirection={sortDirection} onSort={handleSort} column="severity" className="w-[85px]">Severity</SortHeader>
                          <SortHeader sortColumn={sortColumn} sortDirection={sortDirection} onSort={handleSort} column="recommendation">Recommendation</SortHeader>
                          <TableHead className="text-xs w-[40px]" />
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {filteredFindings.map((finding) => (
                          <Fragment key={finding.id}>
                            <TableRow
                              className="cursor-pointer hover:bg-muted/30 transition-colors"
                              onClick={() =>
                                setExpandedFinding(
                                  expandedFinding === finding.id
                                    ? null
                                    : finding.id
                                )
                              }
                            >
                              <TableCell className="text-xs font-mono py-2.5">
                                {finding.line}
                              </TableCell>
                              <TableCell className="text-xs font-mono py-2.5 max-w-[120px] truncate">
                                {finding.file}
                              </TableCell>
                              <TableCell className="text-xs font-semibold py-2.5">
                                {finding.rule.name}
                              </TableCell>
                              <TableCell className="py-2.5">
                                <Badge
                                  variant="outline"
                                  className={`text-[10px] ${categoryColor(finding.rule.category)}`}
                                >
                                  {finding.rule.category}
                                </Badge>
                              </TableCell>
                              <TableCell className="py-2.5">
                                <Badge
                                  variant="outline"
                                  className={`text-[10px] ${severityColor(finding.rule.severity)}`}
                                >
                                  {severityIcon(finding.rule.severity)}
                                  <span className="ml-1">
                                    {finding.rule.severity}
                                  </span>
                                </Badge>
                              </TableCell>
                              <TableCell className="text-xs py-2.5 max-w-[300px]">
                                <span className="line-clamp-2">
                                  {finding.rule.recommendation}
                                </span>
                              </TableCell>
                              <TableCell className="py-2.5">
                                {expandedFinding === finding.id ? (
                                  <ChevronUp className="h-3.5 w-3.5 text-muted-foreground" />
                                ) : (
                                  <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                                )}
                              </TableCell>
                            </TableRow>
                            {expandedFinding === finding.id && (
                              <TableRow>
                                <TableCell
                                  colSpan={7}
                                  className="bg-muted/20 px-6 py-3"
                                >
                                  <div className="space-y-2 text-xs">
                                    <div>
                                      <span className="font-semibold text-muted-foreground">
                                        Reported token:{" "}
                                      </span>
                                      <code className="bg-muted px-1.5 py-0.5 rounded font-mono text-foreground">
                                        {finding.matchedText}
                                      </code>
                                    </div>
                                    <div>
                                      <span className="font-semibold text-muted-foreground">
                                        Explanation:{" "}
                                      </span>
                                      <span>{finding.explanation}</span>
                                    </div>
                                    <div className="flex items-center gap-1.5 pt-1">
                                      <ArrowRight className="h-3 w-3 text-emerald-600" />
                                      <span className="font-semibold text-emerald-700 dark:text-emerald-400">
                                        {finding.assessment === "inventory-only" ? "Review guidance:" : "Migrate to:"}{" "}
                                      </span>
                                      <span>
                                        {finding.rule.recommendation}
                                      </span>
                                    </div>
                                    <div className="flex flex-wrap items-center gap-2 pt-2">
                                      <Button
                                        variant="outline"
                                        size="sm"
                                        className="h-7 text-xs border-emerald-500/40 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/10"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          setGuideRule(finding.rule);
                                          setGuideMatchedText(finding.matchedText);
                                        }}
                                      >
                                        <BookOpen className="h-3 w-3 mr-1" />
                                        Migration Guide
                                      </Button>
                                      <Button
                                        variant="outline"
                                        size="sm"
                                        className="h-7 text-xs border-violet-500/40 text-violet-700 dark:text-violet-400 hover:bg-violet-500/10"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          openAnalyst(finding);
                                        }}
                                      >
                                        <Sparkles className="h-3 w-3 mr-1" />
                                        AI Analyst
                                      </Button>
                                      <Badge
                                        variant="outline"
                                        className="text-[10px] text-muted-foreground"
                                      >
                                        <Clock className="h-3 w-3 mr-1" />
                                        {finding.rule.migrationDeadline}
                                      </Badge>
                                    </div>
                                  </div>
                                </TableCell>
                              </TableRow>
                            )}
                          </Fragment>
                        ))}
                      </TableBody>
                    </Table>
                  </div>

                  {filteredFindings.length === 0 &&
                    result.summary.totalFindings > 0 && (
                      <div className="text-center py-8">
                        <CheckCircle2 className="h-8 w-8 mx-auto text-muted-foreground mb-2" />
                        <p className="text-sm text-muted-foreground">
                          No findings match the selected filters.
                        </p>
                      </div>
                    )}
                </CardContent>
              </Card>
            ) : (
              <Card className="shadow-sm">
                <CardContent className="py-12 text-center">
                  <div className="h-14 w-14 rounded-full bg-muted flex items-center justify-center mx-auto mb-3">
                    <Info className="h-7 w-7 text-muted-foreground" />
                  </div>
                  <p className="font-semibold">
                    {coverageScope.status === "complete" ? "No matches in the inspected scope" : "No findings in the work performed"}
                  </p>
                  <p className="text-sm text-muted-foreground mt-1">
                    {coverageScope.status === "complete"
                      ? "No detection rules matched within the reported modes. This does not establish security or runtime protection."
                      : "Coverage is incomplete or unknown. The absence of findings does not clear the skipped or unverified input."}
                  </p>
                </CardContent>
              </Card>
            )}
          </div>
        )}

        {/* Info Section — when no results yet */}
        {!result && !isScanning && (
          <div className="no-print grid sm:grid-cols-3 gap-4">
            <Card className="shadow-sm">
              <CardContent className="p-4 text-center">
                <div className="h-10 w-10 rounded-lg bg-red-500/10 flex items-center justify-center mx-auto mb-3">
                  <AlertCircle className="h-5 w-5 text-red-500" />
                </div>
                <p className="text-sm font-semibold mb-1">Detect Weak Crypto</p>
                <p className="text-xs text-muted-foreground">
                  Scans for {totalRules} crypto inventory and review patterns — RSA-1024,
                  MD5, SHA-1, DES, 3DES, RC4, TLS 1.0/1.1, PKCS#1 v1.5, weak DH
                  groups, ECB mode, and many more.
                </p>
              </CardContent>
            </Card>
            <Card className="shadow-sm">
              <CardContent className="p-4 text-center">
                <div className="h-10 w-10 rounded-lg bg-emerald-500/10 flex items-center justify-center mx-auto mb-3">
                  <Shield className="h-5 w-5 text-emerald-500" />
                </div>
                <p className="text-sm font-semibold mb-1">
                  Quantum-Safe Recommendations
                </p>
                <p className="text-xs text-muted-foreground">
                  Maps each finding to NIST-approved post-quantum alternatives
                  like ML-KEM (Kyber), ML-DSA (Dilithium), AES-256, and
                  SHA-384/512.
                </p>
              </CardContent>
            </Card>
            <Card className="shadow-sm">
              <CardContent className="p-4 text-center">
                <div className="h-10 w-10 rounded-lg bg-teal-500/10 flex items-center justify-center mx-auto mb-3">
                  <Download className="h-5 w-5 text-teal-500" />
                </div>
                <p className="text-sm font-semibold mb-1">Export Reports</p>
                <p className="text-xs text-muted-foreground">
                  Export findings as JSON, CSV, SARIF (GitHub code scanning) or
                  a CycloneDX CBOM — drop straight into GitHub Advanced
                  Security and quantum-migration inventories.
                </p>
              </CardContent>
            </Card>
          </div>
        )}
          </>
        )}
      </main>

      {/* Migration Guide Modal */}
      <MigrationGuideDialog
        rule={guideRule}
        open={guideRule !== null}
        onOpenChange={(open) => {
          if (!open) {
            setGuideRule(null);
            setGuideMatchedText(undefined);
          }
        }}
        matchedText={guideMatchedText}
      />

      {/* AI Analyst Modal */}
      {analystFinding && (
        <AiAnalystDialog
          finding={analystFinding}
          open
          onOpenChange={(open) => {
            if (!open) setAnalystFinding(null);
          }}
        />
      )}

      {/* Footer */}
      <footer className="border-t border-border/60 bg-white/60 dark:bg-slate-950/60 backdrop-blur-sm mt-auto">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-muted-foreground">
          <p>QuantumSafe Scanner — Post-Quantum Cryptography Readiness</p>
          <p>
            Based on NIST Post-Quantum Cryptography Standards (FIPS 203, 204,
            205)
          </p>
        </div>
      </footer>
    </div>
  );
}
