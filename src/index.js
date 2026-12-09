// rea-remake-anything — full analysis report assembly.

import { detect } from "./detect.js";
import { strings } from "./strings.js";
import { entropyProfile } from "./entropy.js";
import { scanSecrets } from "./secrets.js";
import { peInfo } from "./pe.js";
import { elfInfo } from "./elf.js";

export { detect, strings, entropyProfile, scanSecrets, peInfo, elfInfo };

/**
 * Run every analyzer over a file and return one structured report.
 * The report is plain JSON — safe for CLI output, API responses, and MCP results.
 * @param {string} path - file path to analyze.
 * @param {{stringsLimit?: number, maxFindings?: number}} [opts]
 */
export async function analyze(path, opts = {}) {
  const { readFile, stat } = await import("node:fs/promises");
  const info = await stat(path);
  if (!info.isFile()) throw new Error(`not a file: ${path}`);
  const buf = await readFile(path);
  const size = buf.length;

  const type = detect(buf, path);
  const str = strings(buf, { minLength: 4, limit: opts.stringsLimit ?? 1000 });
  const entropy = entropyProfile(buf);
  const secrets = scanSecrets(buf, { maxFindings: opts.maxFindings ?? 300 });
  const pe = type.type === "pe" ? peInfo(buf) : null;
  const elf = type.type === "elf" ? elfInfo(buf) : null;

  // Top interesting strings: URLs, paths, and the longest strings.
  const interesting = str.ascii
    .filter((s) => /^(https?:\/\/|\/|[A-Za-z]:[\\/]|\.\/|\.\.\/|HKLM|HKCU)/.test(s.value))
    .slice(0, 50)
    .map((s) => s.value);

  return {
    path,
    size,
    detected: type,
    strings: {
      asciiCount: str.ascii.length,
      utf16Count: str.utf16.length,
      total: str.total,
      sample: str.ascii.slice(0, 40).map((s) => s.value),
      interesting,
    },
    entropy,
    secrets: {
      totalFindings: secrets.findings.length,
      bySeverity: Object.fromEntries(
        ["critical", "high", "medium", "info"].map((sev) => [
          sev,
          secrets.findings.filter((f) => f.severity === sev).length,
        ]),
      ),
      counts: secrets.counts,
      findings: secrets.findings.slice(0, 100),
    },
    headers: { pe, elf },
  };
}

export default analyze;
