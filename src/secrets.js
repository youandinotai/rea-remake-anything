// rea-remake-anything — secret / credential / IOC scanner.
// Regex evidence only; findings are leads for the analyst, not verdicts.

const PATTERNS = [
  { id: "aws-access-key", label: "AWS access key ID", regex: /\b(AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b/g, severity: "high" },
  { id: "aws-secret-key", label: "AWS secret key", regex: /\baws.{0,20}(secret|secretkey).{0,10}["']?([0-9a-zA-Z/+]{40})/gi, severity: "critical" },
  { id: "github-token", label: "GitHub personal token", regex: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g, severity: "critical" },
  { id: "github-classic-token", label: "GitHub classic token", regex: /\bgho_[A-Za-z0-9]{36,255}\b/g, severity: "critical" },
  { id: "openai-key", label: "OpenAI API key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,160}\b/g, severity: "critical" },
  { id: "google-api-key", label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, severity: "high" },
  { id: "slack-token", label: "Slack token", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,200}\b/g, severity: "high" },
  { id: "stripe-key", label: "Stripe key", regex: /\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,200}\b/g, severity: "critical" },
  { id: "jwt", label: "JWT token", regex: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, severity: "medium" },
  { id: "private-key-pem", label: "PEM private key block", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, severity: "critical" },
  { id: "generic-api-key", label: "Generic `key=` assignment", regex: /\b(api[_-]?key|apikey|auth[_-]?token|access[_-]?token|secret)\s*[:=]\s*["']?[A-Za-z0-9._\-+/=]{12,200}/gi, severity: "high" },
  { id: "basic-auth", label: "Basic-auth URL", regex: /\bhttps?:\/\/[^/\s:@]+:[^/\s:@]+@[^\s"'<>]+/g, severity: "high" },
  { id: "ipv4", label: "IPv4 address", regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g, severity: "info" },
  { id: "email", label: "Email address", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, severity: "info" },
  { id: "url", label: "URL", regex: /\bhttps?:\/\/[^\s"'<>)\]]+/g, severity: "info" },
  { id: "base64-blob", label: "Long base64 blob", regex: /\b[A-Za-z0-9+/]{64,}={0,2}\b/g, severity: "info" },
];

const SANITIZE = /[0-9a-f]{8,}|[A-Za-z0-9_-]{16,}/g;

/**
 * Scan a text buffer for secrets, credentials, and indicators of compromise.
 * @param {Buffer} buf
 * @param {{maxFindings?: number}} [opts]
 * @returns {{findings: {id:string,label:string,severity:string,value:string,offset:number}[], counts: Record<string, number>}}
 */
export function scanSecrets(buf, { maxFindings = 500 } = {}) {
  const text = buf.toString("utf8", 0, Math.min(buf.length, 16 * 1024 * 1024));
  const findings = [];
  const counts = {};
  const seen = new Set();
  for (const pattern of PATTERNS) {
    pattern.regex.lastIndex = 0;
    let m;
    while ((m = pattern.regex.exec(text)) !== null) {
      counts[pattern.id] = (counts[pattern.id] ?? 0) + 1;
      if (findings.length >= maxFindings) break;
      // Mask high-entropy value material in the returned evidence.
      const raw = m[0];
      const value = pattern.severity === "critical" || pattern.severity === "high"
        ? raw.replace(SANITIZE, (t) => `${t.slice(0, 4)}…${t.slice(-4)}`)
        : raw;
      const key = `${pattern.id}:${m.index}:${raw.slice(0, 32)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({ id: pattern.id, label: pattern.label, severity: pattern.severity, value, offset: m.index });
    }
  }
  findings.sort((a, b) => a.offset - b.offset);
  return { findings: findings.slice(0, maxFindings), counts };
}

export default scanSecrets;
