---
name: rea-anything
description: Use this skill to reverse-engineer and analyze ANYTHING with the rea-remake engine — file type detection, string extraction, entropy profiling, secret/credential scanning, and PE/ELF header parsing. Use when the task names a file, binary, artifact, or unknown blob to dissect, or when asked to "analyze", "scan", "reverse", or "inspect" a target.
---

# REA-Anything engine

The `rea-remake-anything` package (`repos/rea-remake-anything`) is the zero-dependency analysis engine behind the whole rea-remake stack (CLI, API, MCP). It never executes the target; it only reads bytes and reports evidence.

## Capabilities

- `detect(buf, path)` — magic-byte detection for 20+ formats (PE, ELF, Mach-O, ZIP, PNG, PDF, WASM, SQLite, scripts via shebang, text/binary heuristics).
- `strings(buf)` — printable ASCII and UTF-16LE string extraction with offsets.
- `entropyProfile(buf)` — Shannon entropy (whole-file, per-4 KiB chunk, packed-chunk ratio, verdict).
- `scanSecrets(buf)` — credential and IOC regex scan (AWS, GitHub, OpenAI, Slack, Stripe, JWT, PEM keys, URLs, emails, IPs); critical/high values are masked in output.
- `peInfo(buf)` / `elfInfo(buf)` — executable header parsing (machine, sections, entry point, packer suspicion).
- `analyze(path, opts)` — runs everything and returns one structured JSON report.

## How to use it as an agent

1. Import from the package: `import { analyze } from 'rea-remake-anything'` (works from the cli/api/mcps repos via their `file:` dependency), or call it through the `rea` CLI, the `rea-api` HTTP server, or the `rea-mcp` MCP tools.
2. Prefer `analyze()` for one-shot reports. Include the file path and pass `maxFindings` to bound output on big files.
3. Always report evidence with offsets: file type, size, entropy verdict, secret severities, PE/ELF machine and entry point. Never claim a secret is live — findings are leads that must be validated out-of-band.
4. For interactive triage, drill down in stages: `detect` → `entropyProfile` (find packed/encrypted regions) → `strings` (find URLs, paths, registry keys) → `scanSecrets`.
5. The engine is read-only and sandbox-friendly: it takes no network and no writes; safe on untrusted samples.

## Layout

- `repos/rea-remake-anything/src/*.js` — engine modules (one concern per file).
- `repos/rea-remake-anything/test/smoke.js` — self-test; run `node test/smoke.js` after changes.
- Engine repo: <https://github.com/youandinotai/rea-remake-anything>.
