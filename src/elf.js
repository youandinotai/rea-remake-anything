// rea-remake-anything — ELF binary header analysis.

const MACHINES = {
  3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64 (AArch64)",
  8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 243: "RISC-V",
};
const TYPES = { 1: "relocatable", 2: "executable", 3: "shared object", 4: "core dump" };

/**
 * Parse the ELF header of a Linux/Unix binary.
 * @param {Buffer} buf
 * @returns {object | null} null when the file is not an ELF image.
 */
export function elfInfo(buf) {
  if (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  const cls = buf[4] === 1 ? "32-bit" : buf[4] === 2 ? "64-bit" : "unknown";
  const endian = buf[5] === 1 ? "little" : buf[5] === 2 ? "big" : "unknown";
  const machine = buf.readUInt16LE(18);
  const type = buf.readUInt16LE(16);
  let entry = null;
  if (cls === "64-bit") {
    entry = endian === "little" ? buf.readBigUInt64LE(24).toString(16) : buf.readBigUInt64BE(24).toString(16);
  } else {
    entry = `0x${(endian === "little" ? buf.readUInt32LE(24) : buf.readUInt32BE(24)).toString(16)}`;
  }
  return {
    isELF: true,
    class: cls,
    endian,
    machine: MACHINES[machine] ?? `0x${machine.toString(16)}`,
    type: TYPES[type] ?? `0x${type.toString(16)}`,
    entryPoint: entry,
  };
}

export default elfInfo;
