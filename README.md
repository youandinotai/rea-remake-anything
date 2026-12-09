# rea-remake-anything

The **ANYTHING engine** of the rea-remake stack: a zero-dependency Node (ESM) library that reverse-engineers and analyzes any file you point it at — without ever executing it.

Part of the `rea-remake` family: [`rea-remake-cli`](https://github.com/youandinotai/rea-remake-cli) (shell), [`rea-remake-api`](https://github.com/youandinotai/rea-remake-api) (HTTP dev server), [`rea-remake-mcps`](https://github.com/youandinotai/rea-remake-mcps) (MCP servers).

## Capabilities

| Module | What it does |
| --- | --- |
| `detect` | Magic-byte detection for PE, ELF, Mach-O, ZIP/JAR/APK, GZIP, PNG, JPEG, GIF, PDF, WASM, SQLite, 7z, RAR, Java class, OLE, scripts (shebang), text/binary heuristics |
| `strings` | Printable ASCII + UTF-16LE string extraction with offsets |
| `entropyProfile` | Shannon entropy: whole-file, per-chunk, packed-chunk ratio, verdict |
| `scanSecrets` | Credential/IOC regex scan: AWS, GitHub, OpenAI, Slack, Stripe, JWT, PEM keys, URLs, emails, IPs, base64 blobs (high/critical values masked) |
| `peInfo` | PE headers: machine, sections, entry point, subsystem, packer suspicion |
| `elfInfo` | ELF headers: class, endianness, machine, type, entry point |
| `analyze` | Runs everything, returns one structured JSON report |

## Usage

```js
import { analyze, detect, scanSecrets } from "rea-remake-anything";

const report = await analyze("C:\\samples\\app.exe", { maxFindings: 200 });
console.log(JSON.stringify(report, null, 2));
```

## Principles

- **Read-only:** no network, no writes, never executes the target. Safe on untrusted samples.
- **Evidence-first:** every finding carries offsets and severity; secrets are masked in output.
- **Zero dependencies:** runs on stock Node ≥ 20.

## Test

```powershell
npm test   # node test/smoke.js
```

## License

MIT
