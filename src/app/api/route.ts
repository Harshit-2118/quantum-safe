import { analyzeJavaScriptTls } from "@/lib/javascript-tls";
import { canonicalizeTlsSourceSites, readTlsSourceObservation, readTlsSourceReport, TLS_SOURCE_RAW_LIMIT, TLS_SOURCE_UNVERIFIED,
  type TlsSourceReport, type TlsSourceReason, type TlsSourceSite } from "@/lib/source-tls-report";
import { type NextRequest, NextResponse } from "next/server";
import { hasPotentialAesSource } from "@/lib/aes-evidence";
import { browserAesFlow, discloseBrowserAesScope } from "@/lib/aes-disclosure";
import { scanTextWithCoverage, aggregateResults, summarizeResults } from "@/lib/scanner";
import { hasNonScanLineBreak } from "@/lib/scan-lines";
import { detectPqcSignals, type PqcAgility } from "@/lib/quantum-score";
import type { Finding } from "@/lib/crypto-rules";
import { annotateSource } from "@/lib/source-context";
import type {
  WebCoverageReason, WebScanCoverage, WebScanCoverageEntry, WebScanResult,
} from "@/lib/web-scan-coverage";

function syntaxReason(status: string): WebCoverageReason {
  switch (status) {
    case "unsupported-language": return "unsupported-syntax";
    case "parse-error": return "syntax-error";
    case "size-limit": return "syntax-size-limit";
    default: return "syntax-unavailable";
  }
}

export async function POST(request: NextRequest) {
  let formData: FormData;
  try {
    formData = await request.formData();
  } catch {
    return NextResponse.json({ error: "The scan input could not be read." }, { status: 400 });
  }

  try {
    const textInputs = formData.getAll("text");
    const staticTlsFlag=formData.getAll("sourceTls");
    if (staticTlsFlag.length>1 || (staticTlsFlag.length && staticTlsFlag[0] !== "1"))
      return NextResponse.json({error:"Static TLS inventory requires sourceTls=1."},{status:400});
    const requestedTls=staticTlsFlag.length === 1;
    const tlsInputs:{path:string;source:string}[]=[];
    const tlsRows:TlsSourceSite[]=[];
    const tlsReasons=new Set<TlsSourceReason>();
    let tlsBytes=0;
    const tlsUpload=(name:string)=>/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(name);
    if (textInputs.length > 1) {
      return NextResponse.json({ error: "Only one pasted text field is allowed." }, { status: 400 });
    }
    for (const name of formData.keys()) {
      if (name !== "text" && name !== "files" && name !== "sourceTls") {
        return NextResponse.json({ error: "Only text, file and static TLS mode fields are supported." }, { status: 400 });
      }
    }

    const textInput = textInputs[0];
    const uploads = formData.getAll("files");
    if ((textInput !== undefined && typeof textInput !== "string") ||
        uploads.some(file => typeof file === "string")) {
      return NextResponse.json({ error: "The scan inputs were not in the expected format." }, { status: 400 });
    }
    const pasted = typeof textInput === "string" ? textInput : null;
    if (pasted !== null && !pasted.trim()) {
      return NextResponse.json({ error: "The pasted text is empty." }, { status: 400 });
    }
    if (pasted === null && uploads.length === 0) {
      return NextResponse.json(
        { error: "No input provided. Please upload files or paste text." },
        { status: 400 }
      );
    }

    const allFindings: Finding[] = [];
    const findingInputs: number[] = [];
    const entries: WebScanCoverageEntry[] = [];
    // Inventory-only references; only useful for the complete-result score.
    const agility: PqcAgility = { filesWithPqc: 0, signals: [] };
    const signalSet = new Set<string>();
    let omitSnippets = requestedTls;
    function notePqc(content: string) {
      const hits = detectPqcSignals(content);
      if (hits.length) {
        agility.filesWithPqc++;
        hits.forEach(hit => signalSet.add(hit));
      }
    }

    function addInput(input: WebScanCoverageEntry["input"], index: number, content: string, fileName: string) {
      omitSnippets ||= hasPotentialAesSource(content) || /\\(?:u[0-9a-f]{4}|u\{[0-9a-f]+\}|x[0-9a-f]{2})/i.test(content);
      const raw = scanTextWithCoverage(content, fileName);
      const { omittedLines } = raw;
      const reasons: WebCoverageReason[] = [];
      if (omittedLines) reasons.push("line-length-limit");
      if (raw.regexErrors) reasons.push("regex-error");
      let mode: WebScanCoverageEntry["mode"] = "regex-only";
      let findings = raw.findings;
      if (raw.inspectedLines === 0) {
        if (requestedTls && input === "upload" && tlsUpload(fileName)) tlsReasons.add("input-omitted");
        if (!omittedLines) reasons.push("empty-file");
        entries.push({ input, index, mode: input === "paste" ? mode : "unscanned",
          status: "unscanned", omittedLines, reasons });
        return;
      }
      if (input === "upload") {
        mode = "syntax-fallback";
        // Do not give omitted text to the parser: it could influence evidence on
        // an eligible line or appear in a multi-line finding's matched text.
        if (omittedLines === 0 && hasNonScanLineBreak(content)) {
          reasons.push("syntax-line-break-mismatch");
        } else if (omittedLines === 0) {
          try {
            const annotated = annotateSource(content, fileName, findings);
            if (annotated.status === "parsed") {
              mode = "syntax";
              findings = annotated.findings;
              if (annotated.flowSummary?.limitReached) reasons.push("syntax-budget");
              if (Object.entries(annotated.flowSummary?.skippedCalls ?? {}).some(([code, count]) =>
                /^(?:aes-|web-crypto-aes-)/.test(code) && count > 0)) reasons.push("aes-binding-limit");
            } else {
              reasons.push(syntaxReason(annotated.status));
            }
          } catch {
            reasons.push("syntax-unavailable");
          }
        }
      }
      omitSnippets ||= findings.some(finding => Boolean(finding.dataFlow?.aes));
      if (findings.some(finding => finding.dataFlow?.aes && !browserAesFlow(finding))) {
        if (!reasons.includes("syntax-error")) reasons.push("syntax-error");
        for (const incompatible of ["aes-binding-limit", "syntax-budget"] as const) {
          const index = reasons.indexOf(incompatible);
          if (index >= 0) reasons.splice(index, 1);
        }
        mode = "syntax-fallback";
        findings = findings.filter(finding => !finding.dataFlow?.aes || browserAesFlow(finding));
      }
      if (requestedTls && input === "upload" && tlsUpload(fileName)) {
        const size = new TextEncoder().encode(content).length;
        const extension = fileName.slice(fileName.lastIndexOf(".")).toLowerCase();
        // The wrapper parser must never see omitted or syntax-fallback source.
        if (omittedLines || mode !== "syntax") tlsReasons.add("input-omitted");
        else if (tlsInputs.length>=32 || size>256*1024 || tlsBytes+size>1024*1024) tlsReasons.add("input-budget");
        else {tlsInputs.push({path:"input-"+index+extension,source:content});tlsBytes+=size;}
      }
      if (reasons.length === 0 && !omitSnippets) notePqc(content);
      for (const finding of findings) {
        allFindings.push(finding);
        findingInputs.push(entries.length + 1);
      }
      entries.push({ input, index, mode, status: reasons.length ? "partial" : "complete", omittedLines, reasons });
    }

    const unscannedUpload = (index: number, reason: WebCoverageReason) =>
      entries.push({ input: "upload", index, mode: "unscanned", status: "unscanned",
        omittedLines: reason === "empty-file" ? 0 : null, reasons: [reason] });

    for (const [index, file] of uploads.entries()) {
      // String parts were rejected above; the guard also narrows the element type.
      if (typeof file === "string") continue;
      const noteTlsFailure=()=>{if (requestedTls && tlsUpload(file.name)) tlsReasons.add("input-omitted");};
      let buffer: ArrayBuffer;
      try {
        buffer = await file.arrayBuffer();
      } catch {
        noteTlsFailure();unscannedUpload(index + 1, "upload-read-error");
        continue;
      }
      let content: string;
      try {
        content = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
      } catch {
        noteTlsFailure();unscannedUpload(index + 1, "invalid-utf8");
        continue;
      }
      if (!content.trim()) {
        noteTlsFailure();unscannedUpload(index + 1, "empty-file");
        continue;
      }
      addInput("upload", index + 1, content, file.name);
    }
    if (pasted !== null) addInput("paste", 1, pasted, "Pasted Text");

    let sourceTls:TlsSourceReport|undefined;
    if (requestedTls) {
      if (pasted !== null) tlsReasons.add("web-upload-only");
      const eligible=new Set(tlsInputs.map(file=>file.path));
      try {
        const output=analyzeJavaScriptTls(tlsInputs);
        if (output.limited) tlsReasons.add("bounded-analysis");
        if (!Array.isArray(output.observations)) tlsReasons.add("analysis-failed");
        else if (output.observations.length > TLS_SOURCE_RAW_LIMIT) tlsReasons.add("input-budget");
        else for (const entry of output.observations) {
          if (!entry || typeof entry !== "object") {tlsReasons.add("analysis-failed");tlsRows.length=0;break;}
          const {file,...data}=entry;
          const observation=readTlsSourceObservation(data);
          const input=typeof file === "string" ? Number(file.match(/^input-([1-9][0-9]*)\./)?.[1]) : NaN;
          if (!observation || !observation.consumer.startsWith("node.") || !eligible.has(file) || !Number.isSafeInteger(input)) {
            tlsReasons.add("analysis-failed");tlsRows.length=0;break;
          }
          tlsRows.push({...observation,input});
        }
      } catch { tlsReasons.add("analysis-failed");tlsRows.length=0; }
      const collected = canonicalizeTlsSourceSites(tlsRows);
      if (collected.conflicts.node || collected.conflicts.python) tlsReasons.add("bounded-analysis");
      if (collected.limited) tlsReasons.add("input-budget");
      sourceTls={version:"tls-source-1",evidenceKind:"static-configuration",scope:"web-upload",boundaries:TLS_SOURCE_UNVERIFIED,
        coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},node:{mode:tlsReasons.size ? "partial" :
          tlsInputs.length ? "bounded" : "not-inspected",inputs:tlsInputs.length,reasons:[...tlsReasons]}},observations:collected.observations};
      if (!readTlsSourceReport(sourceTls)) throw new Error("Static TLS metadata unavailable.");
    }
    const inputsUnscanned = entries.filter(entry => entry.status === "unscanned").length;
    const inputsScanned = entries.length - inputsUnscanned;
    const coverage: WebScanCoverage = {
      schemaVersion: "1.0",
      status: entries.every(entry => entry.status === "complete") ? "complete" : "partial",
      inputsAttempted: entries.length,
      inputsScanned,
      inputsUnscanned,
      omittedLines: entries.reduce((total, entry) => total + (entry.omittedLines ?? 0), 0),
      entries,
    };

    // Another input in the same request may be a helper supplying the material
    // without naming AES. Do not export raw match slices, free-form trace text
    // or PQC suffixes from any input once the request triggers this privacy gate.
    const privateScope = omitSnippets || coverage.status === "partial";
    const disclosedFindings = privateScope ? allFindings.flatMap((finding, index) => {
      const disclosed = discloseBrowserAesScope(finding, index + 1, findingInputs[index]);
      return disclosed ? [disclosed] : [];
    }) : allFindings;
    agility.signals = [...signalSet];
    const result: WebScanResult = coverage.status === "complete"
      ? { ...aggregateResults(disclosedFindings, inputsScanned, privateScope ? undefined : agility), findings: disclosedFindings, coverage }
      : { findings: disclosedFindings, summary: summarizeResults(disclosedFindings, inputsScanned), readiness: null, coverage };
    return NextResponse.json(sourceTls ? {...result,sourceTls} : result);
  } catch {
    return NextResponse.json(
      { error: "An unexpected error occurred during scanning." },
      { status: 500 }
    );
  }
}
