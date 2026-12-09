// rea-remake-anything — printable string extraction (ASCII + UTF-16LE).

/**
 * Extract printable ASCII strings of at least `minLength` characters.
 * @param {Buffer} buf
 * @param {{minLength?: number, limit?: number}} [opts]
 * @returns {{value: string, offset: number}[]}
 */
export function asciiStrings(buf, { minLength = 4, limit = 2000 } = {}) {
  const out = [];
  let current = "";
  let start = -1;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start < 0) start = i;
      current += String.fromCharCode(b);
    } else {
      if (current.length >= minLength) {
        out.push({ value: current, offset: start });
        if (out.length >= limit) return out;
      }
      current = "";
      start = -1;
    }
  }
  if (current.length >= minLength) out.push({ value: current, offset: start });
  return out;
}

/**
 * Extract UTF-16LE strings (common in Windows binaries, .NET, Java).
 * @param {Buffer} buf
 * @param {{minLength?: number, limit?: number}} [opts]
 * @returns {{value: string, offset: number}[]}
 */
export function utf16Strings(buf, { minLength = 4, limit = 2000 } = {}) {
  const out = [];
  let current = "";
  let start = -1;
  for (let i = 0; i + 1 < buf.length; i += 2) {
    const lo = buf[i];
    const hi = buf[i + 1];
    const printable = hi === 0 && lo >= 0x20 && lo <= 0x7e;
    if (printable) {
      if (start < 0) start = i;
      current += String.fromCharCode(lo);
    } else {
      if (current.length >= minLength) {
        out.push({ value: current, offset: start });
        if (out.length >= limit) return out;
      }
      current = "";
      start = -1;
    }
  }
  if (current.length >= minLength) out.push({ value: current, offset: start });
  return out;
}

/**
 * Extract both ASCII and UTF-16LE strings.
 * @returns {{ascii: {value:string,offset:number}[], utf16: {value:string,offset:number}[], total: number}}
 */
export function strings(buf, opts = {}) {
  const ascii = asciiStrings(buf, opts);
  const utf16 = utf16Strings(buf, opts);
  return { ascii, utf16, total: ascii.length + utf16.length };
}

export default strings;
