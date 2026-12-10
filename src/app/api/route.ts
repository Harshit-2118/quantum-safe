import { NextRequest, NextResponse } from "next/server";
import { scanText, aggregateResults } from "@/lib/scanner";
import { detectPqcSignals, type PqcAgility } from "@/lib/quantum-score";
import type { ScanResult } from "@/lib/crypto-rules";
import { annotateSource } from "@/lib/source-context";

export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const textInput = formData.get("text") as string | null;
    const files = formData.getAll("files") as File[] | null;

    if (!textInput && (!files || files.length === 0)) {
      return NextResponse.json(
        { error: "No input provided. Please upload files or paste text." },
        { status: 400 }
      );
    }

    const allFindings: ReturnType<typeof scanText> = [];
    let totalFiles = 0;

    // Inventory-only text references, including comments/TODOs. The scoring
    // boundary never treats these as verified use or grants readiness credit.
    const agility: PqcAgility = { filesWithPqc: 0, signals: [] };
    const signalSet = new Set<string>();
    const notePqc = (content: string) => {
      const hits = detectPqcSignals(content);
      if (hits.length > 0) {
        agility.filesWithPqc++;
        hits.forEach((h) => signalSet.add(h));
      }
    };

    // Scan uploaded files
    if (files && files.length > 0) {
      for (const file of files) {
        totalFiles++;
        try {
          const buffer = await file.arrayBuffer();
          const content = new TextDecoder("utf-8", { fatal: false }).decode(buffer);
          notePqc(content);
          const findings = annotateSource(content, file.name, scanText(content, file.name)).findings;
          allFindings.push(...findings);
        } catch {
          // Skip binary or unreadable files
        }
      }
    }

    // Scan pasted text
    if (textInput && textInput.trim().length > 0) {
      totalFiles++;
      notePqc(textInput);
      const findings = scanText(textInput, "Pasted Text");
      allFindings.push(...findings);
    }

    agility.signals = [...signalSet];

    const result: ScanResult = aggregateResults(allFindings, totalFiles, agility);

    return NextResponse.json(result);
  } catch {
    return NextResponse.json(
      { error: "An unexpected error occurred during scanning." },
      { status: 500 }
    );
  }
}
