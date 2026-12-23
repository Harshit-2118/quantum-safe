/** Logical line lengths are measured in JavaScript UTF-16 code units. */
export const MAX_SCAN_LINE_LENGTH = 2000;

/** LF and CRLF delimit lines. A bare CR is content, including at end of input. */
export function logicalScanLines(content: string): string[] {
  const lines = content.split("\n");
  // Only entries followed by LF can have the CR part of a CRLF terminator.
  for (let i = 0; i < lines.length - 1; i++) {
    if (lines[i].endsWith("\r")) lines[i] = lines[i].slice(0, -1);
  }
  return lines;
}

export function countOmittedScanLines(content: string): number {
  return logicalScanLines(content).reduce(
    (count, line) => count + Number(line.length > MAX_SCAN_LINE_LENGTH), 0,
  );
}

/**
 * The syntax parsers may count these as line terminators while the regex scanner
 * counts only LF and CRLF. A mismatched terminator before later content makes
 * syntax positions incomparable. A terminal bare terminator cannot displace
 * another finding's location.
 */
export function hasNonScanLineBreak(content: string): boolean {
  return /\r(?=[^\n])|[\u2028\u2029](?=[\s\S])/.test(content);
}
