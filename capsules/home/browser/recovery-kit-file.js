export const MAX_RECOVERY_KIT_FILE_BYTES = 32 * 1024 * 1024;
export const RECOVERY_KIT_SIZE_MESSAGE = `This Recovery Kit exceeds the ${MAX_RECOVERY_KIT_FILE_BYTES / (1024 * 1024)} MiB limit after formatting is removed. Keep the original file. On the destination Home computer, run elastos recovery-kit stage --file <path> with its path, then choose the reference file the command creates.`;
export const LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA = "elastos.full-recovery-bundle.local-reference/v1";

export function recoveryKitKind(kit) {
  if (kit?.schema === "elastos.full-recovery-bundle/v1") return "bundle";
  if (kit?.schema === "elastos.full-recovery-bundle.package/v1") return "package";
  if (kit?.schema === LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA
    && ["bundle", "package"].includes(kit.kind)
    && typeof kit.sha256 === "string" && /^[a-f0-9]{64}$/.test(kit.sha256)
    && typeof kit.capability === "string" && /^[a-f0-9]{64}$/.test(kit.capability)
    && Number.isSafeInteger(kit.bytes) && kit.bytes > 0
    && typeof kit.principal_id === "string" && kit.principal_id.trim()
    && typeof kit.localhost_root === "string" && kit.localhost_root.trim()
    && typeof kit.has_profile === "boolean"
    && Object.keys(kit).length === 9 && kit.filename === `${kit.sha256}.json`) return kit.kind;
  return "";
}

const INVALID_KIT = "Choose a valid full Recovery Kit JSON file.";

export async function readRecoveryKitFile(file) {
  try {
    const json = file.size <= MAX_RECOVERY_KIT_FILE_BYTES
      ? await file.text()
      : await readFormattedKit(file);
    const kit = JSON.parse(json);
    if (kit?.schema === LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA && !recoveryKitKind(kit)) throw new Error(INVALID_KIT);
    return kit;
  } catch (error) {
    if (error.message === RECOVERY_KIT_SIZE_MESSAGE) throw error;
    throw new Error(INVALID_KIT);
  }
}

// Older files can have more indentation than the current export. Only JSON's
// four whitespace bytes outside strings can be omitted. Read bounded slices so
// a large selected file never needs to be loaded into memory all at once.
async function readFormattedKit(file) {
  const compact = new Uint8Array(MAX_RECOVERY_KIT_FILE_BYTES);
  const chunkSize = 64 * 1024;
  const delimiters = new Set([0x22, 0x2c, 0x3a, 0x5b, 0x5d, 0x7b, 0x7d]); // " , : [ ] { }
  let used = 0;
  let quoted = false;
  let escaped = false;
  let whitespace = false;
  for (let offset = 0; offset < file.size; offset += chunkSize) {
    const chunk = new Uint8Array(await file.slice(offset, offset + chunkSize).arrayBuffer());
    // File.text removes a UTF-8 BOM only at the start of the original file.
    const bom = offset === 0 && chunk[0] === 0xef && chunk[1] === 0xbb && chunk[2] === 0xbf;
    for (const byte of bom ? chunk.subarray(3) : chunk) {
      if (quoted) {
        if (escaped) escaped = false;
        else if (byte === 0x5c) escaped = true;
        else if (byte === 0x22) quoted = false;
      } else {
        if (byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d) {
          whitespace = true;
          continue;
        }
        // A gap between two parts of a number or literal is invalid JSON.
        // Dropping the gap would turn those parts into a different value.
        if (whitespace && used && !delimiters.has(compact[used - 1]) && !delimiters.has(byte)) {
          throw new Error(INVALID_KIT);
        }
        whitespace = false;
        quoted = byte === 0x22;
      }
      if (used === compact.length) throw new Error(RECOVERY_KIT_SIZE_MESSAGE);
      compact[used++] = byte;
    }
  }
  return new TextDecoder("utf-8", { ignoreBOM: true }).decode(compact.subarray(0, used));
}
