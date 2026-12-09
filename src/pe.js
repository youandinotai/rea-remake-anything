// rea-remake-anything — PE (Portable Executable) header analysis.

const MACHINES = {
  0x14c: "i386", 0x8664: "x86-64", 0xaa64: "ARM64", 0x1c0: "ARM",
  0x200: "IA-64", 0x166: "MIPS", 0x1f0: "PowerPC",
};

/**
 * Parse the DOS/PE headers of a Windows executable.
 * @param {Buffer} buf
 * @returns {object | null} null when the file is not a PE image.
 */
export function peInfo(buf) {
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const eLfanew = buf.readUInt32LE(0x3c);
  if (eLfanew + 24 > buf.length) return { isPE: false, reason: "truncated" };
  if (buf.toString("ascii", eLfanew, eLfanew + 4) !== "PE\0\0") return { isPE: false, reason: "no PE signature" };

  const machine = buf.readUInt16LE(eLfanew + 4);
  const numSections = buf.readUInt16LE(eLfanew + 6);
  const timestamp = buf.readUInt32LE(eLfanew + 8);
  const optHeaderOffset = eLfanew + 24;
  const optMagic = buf.readUInt16LE(optHeaderOffset);

  let entryPoint = null;
  let imageBase = null;
  let subsystem = null;
  if (optMagic === 0x10b) {
    entryPoint = buf.readUInt32LE(optHeaderOffset + 16);
    imageBase = buf.readUInt32LE(optHeaderOffset + 28);
    subsystem = buf.readUInt16LE(optHeaderOffset + 68);
  } else if (optMagic === 0x20b) {
    entryPoint = buf.readUInt32LE(optHeaderOffset + 16);
    imageBase = buf.readBigUInt64LE(optHeaderOffset + 24).toString();
    subsystem = buf.readUInt16LE(optHeaderOffset + 68);
  }

  const sections = [];
  const sectionTable = optHeaderOffset + (optMagic === 0x10b ? 96 : 112) + buf.readUInt16LE(optHeaderOffset + (optMagic === 0x10b ? 92 : 108));
  for (let i = 0; i < numSections; i++) {
    const off = sectionTable + i * 40;
    if (off + 40 > buf.length) break;
    const name = buf.toString("ascii", off, off + 8).replace(/\0.*$/, "");
    sections.push({
      name,
      virtualSize: buf.readUInt32LE(off + 8),
      virtualAddress: buf.readUInt32LE(off + 12),
      rawSize: buf.readUInt32LE(off + 16),
      rawOffset: buf.readUInt32LE(off + 20),
    });
  }

  const packed = sections.some((s) => /upx|aspack|petite|mpress|pack|protect/i.test(s.name));

  return {
    isPE: true,
    machine: MACHINES[machine] ?? `0x${machine.toString(16)}`,
    numSections,
    timestamp,
    timestampISO: timestamp ? new Date(timestamp * 1000).toISOString() : null,
    subsystem,
    entryPoint,
    imageBase,
    packedSuspicion: packed,
    sections,
  };
}

export default peInfo;
