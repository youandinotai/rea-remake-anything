// rea-remake-anything — smoke test: builds a fake PE + fake text file, runs all analyzers.
import { analyze, detect, strings, entropyProfile, scanSecrets } from "../src/index.js";
import { writeFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = await mkdtemp(join(tmpdir(), "rea-smoke-"));
const failures = [];

function check(name, cond) {
  if (cond) console.log(`ok   ${name}`);
  else {
    failures.push(name);
    console.error(`FAIL ${name}`);
  }
}

try {
  // Fake minimal PE (DOS header + e_lfanew + PE signature).
  const pe = Buffer.alloc(0x200);
  pe.write("MZ", 0, "ascii");
  pe.writeUInt32LE(0x80, 0x3c);
  pe.write("PE\0\0", 0x80, "ascii");
  pe.writeUInt16LE(0x8664, 0x84);
  pe.writeUInt16LE(1, 0x86);
  const pePath = join(dir, "fake.exe");
  await writeFile(pePath, pe);

  // Text file with a fake secret and URL.
  const txtPath = join(dir, "notes.txt");
  await writeFile(txtPath, "Hello from rea-remake\napi_key=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcdef\nhttps://example.com/download\n");

  const peReport = await analyze(pePath);
  check("PE detected as pe", peReport.detected.type === "pe");
  check("PE headers parsed", peReport.headers.pe?.machine === "x86-64");

  const txtReport = await analyze(txtPath);
  check("txt detected as text/script", ["text", "script"].includes(txtReport.detected.type) || txtReport.detected.format === "text");
  check("openai-key found", (txtReport.secrets.counts["openai-key"] ?? 0) >= 1);
  check("url found", (txtReport.secrets.counts.url ?? 0) >= 1);

  const det = detect(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01]));
  check("detect ELF", det.type === "elf");

  const s = strings(Buffer.from("ABCD\nEFGHIJKL"));
  check("ascii strings", s.ascii.some((x) => x.value === "EFGHIJKL"));

  const e = entropyProfile(Buffer.alloc(4096, 0x41));
  check("low entropy for constant buffer", e.whole < 0.1);

  const sec = scanSecrets(Buffer.from("AKIAIOSFODNN7EXAMPLE deadbeef"));
  check("aws key pattern found", (sec.counts["aws-access-key"] ?? 0) >= 1);
} finally {
  await rm(dir, { recursive: true, force: true });
}

if (failures.length) {
  console.error(`\n${failures.length} failure(s)`);
  process.exit(1);
}
console.log("\nAll smoke tests passed.");
