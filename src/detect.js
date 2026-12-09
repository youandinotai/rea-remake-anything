// rea-remake-anything — file type detection (magic bytes, no dependencies).
// Returns a structured detection result for ANYTHING you point it at.

const MAGIC = [
  { id: "pe", label: "PE executable (Windows)", offset: 0, bytes: [0x4d, 0x5a] },
  { id: "elf", label: "ELF binary (Linux/Unix)", offset: 0, bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { id: "macho-le", label: "Mach-O 32-bit little-endian", offset: 0, bytes: [0xce, 0xfa, 0xed, 0xfe] },
  { id: "macho-be", label: "Mach-O big-endian", offset: 0, bytes: [0xfe, 0xed, 0xfa, 0xce] },
  { id: "macho64-le", label: "Mach-O 64-bit little-endian", offset: 0, bytes: [0xcf, 0xfa, 0xed, 0xfe] },
  { id: "zip", label: "ZIP archive (also JAR/APK/DOCX/XLSX/EPUB)", offset: 0, bytes: [0x50, 0x4b] },
  { id: "gzip", label: "GZIP compressed", offset: 0, bytes: [0x1f, 0x8b] },
  { id: "png", label: "PNG image", offset: 0, bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { id: "jpeg", label: "JPEG image", offset: 0, bytes: [0xff, 0xd8, 0xff] },
  { id: "gif", label: "GIF image", offset: 0, bytes: [0x47, 0x49, 0x46, 0x38] },
  { id: "pdf", label: "PDF document", offset: 0, bytes: [0x25, 0x50, 0x44, 0x46] },
  { id: "wasm", label: "WebAssembly module", offset: 0, bytes: [0x00, 0x61, 0x73, 0x6d] },
  { id: "sqlite", label: "SQLite database", offset: 0, bytes: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33, 0x00] },
  { id: "7z", label: "7-Zip archive", offset: 0, bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
  { id: "rar", label: "RAR archive", offset: 0, bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07] },
  { id: "java-class", label: "Java class file", offset: 0, bytes: [0xca, 0xfe, 0xba, 0xbe] },
  { id: "ole", label: "OLE compound document (MS Office legacy)", offset: 0, bytes: [0xd0, 0xcf, 0x11, 0xe0] },
  { id: "bzip2", label: "BZIP2 compressed", offset: 0, bytes: [0x42, 0x5a, 0x68] },
  { id: "xz", label: "XZ compressed", offset: 0, bytes: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] },
  { id: "der", label: "DER certificate", offset: 0, bytes: [0x30, 0x82] },
];

const SHEBANG = /^#!\s*(\S+)/;

function matches(buf, magic) {
  if (buf.length < magic.offset + magic.bytes.length) return false;
  for (let i = 0; i < magic.bytes.length; i++) {
    if (buf[magic.offset + i] !== magic.bytes[i]) return false;
  }
  return true;
}

/**
 * Detect a file's type from its leading bytes and textual heuristics.
 * @param {Buffer} buf - the file bytes (head is enough, 4 KiB+ recommended).
 * @param {string} [path] - file path used only for extension hints.
 * @returns {{ type: string, label: string, format: string, details?: object }}
 */
export function detect(buf, path = "") {
  const sample = buf.subarray(0, 64 * 1024);
  for (const magic of MAGIC) {
    if (matches(sample, magic)) {
      return { type: magic.id, label: magic.label, format: "binary", details: { magic: magic.id } };
    }
  }
  const text = sample.toString("utf8", 0, Math.min(sample.length, 4096));
  const shebang = text.match(SHEBANG);
  if (shebang) {
    return { type: "script", label: `Script (${shebang[1]})`, format: "text", details: { interpreter: shebang[1] } };
  }
  const pathLower = path.toLowerCase();
  const extHints = {
    ".js": "JavaScript", ".mjs": "JavaScript module", ".ts": "TypeScript",
    ".py": "Python", ".json": "JSON", ".html": "HTML", ".css": "CSS",
    ".md": "Markdown", ".yml": "YAML", ".yaml": "YAML", ".xml": "XML",
    ".sh": "Shell script", ".ps1": "PowerShell script", ".bat": "Batch script",
  };
  for (const [ext, label] of Object.entries(extHints)) {
    if (pathLower.endsWith(ext)) return { type: ext.slice(1), label, format: "text", details: { extension: ext } };
  }
  // Text vs binary heuristic: control-char ratio over the first 8 KiB.
  const window = sample.subarray(0, 8192);
  let controls = 0;
  for (const byte of window) {
    if (byte === 0 || (byte < 0x09) || (byte > 0x0d && byte < 0x20)) controls++;
  }
  if (window.length > 0 && controls / window.length < 0.02) {
    return { type: "text", label: "Plain text", format: "text" };
  }
  return { type: "binary", label: "Binary data (unknown)", format: "binary" };
}

export default detect;
