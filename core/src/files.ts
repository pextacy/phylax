/**
 * Sealed documents and chunked files for Phylax Seal.
 *
 * A file that does not fit one envelope (≤ 48 KB on chain) is split into an
 * ordered series: one `file-manifest` envelope (name, size, SHA-256 of the whole
 * file, SHA-256 of every chunk) followed by `file-chunk` envelopes. Every part
 * is sealed separately to the same recipients, so the chain only sees N
 * ciphertexts of similar size.
 *
 * Security of reassembly:
 * - the random 128-bit file id travels inside the ciphertext, so an outsider
 *   cannot address chunks to an in-flight file;
 * - parts are grouped by (poster, file id): the mailbox records `msg.sender`,
 *   which cannot be forged, so another recipient of an anonymous or
 *   multi-recipient envelope cannot inject parts into someone else's file;
 * - every chunk must match the manifest's hash for its index, and the joined
 *   bytes must match the manifest's whole-file SHA-256 and size. Anything else
 *   is reported, never silently saved.
 */
import { envelopeSize, type SealMode } from "@qorechain/qoreseal";
import { bytesToHex, sha256 } from "viem";

/** The sealed payload: a small header (name, type) authenticated inside the ciphertext. */
export interface SealedDoc {
  kind: "message" | "file" | "file-manifest" | "file-chunk";
  name?: string;
  mime?: string;
  text?: string;
  dataB64?: string;
  sentAt: string;
  /** Chunked files: the part's place in its file. */
  file?: {
    id: string;
    total: number;
    /** file-chunk only. */
    index?: number;
    /** Whole file (manifest, single file) or this chunk (file-chunk). Hex SHA-256. */
    sha256?: string;
    /** file-manifest: whole-file size in bytes. */
    size?: number;
    /** file-manifest: SHA-256 of every chunk, in order. */
    chunks?: string[];
  };
}

/** The largest envelope Phylax Seal posts (the mailbox allows 64 KB; 48 KB keeps gas and log size sane). */
export const MAX_SEAL_ENVELOPE = 48 * 1024;

export const encodeDoc = (d: SealedDoc): Uint8Array => new TextEncoder().encode(JSON.stringify(d));

export function decodeDoc(bytes: Uint8Array): SealedDoc | null {
  try {
    const d = JSON.parse(new TextDecoder().decode(bytes)) as SealedDoc;
    return d && typeof d.kind === "string" ? d : null;
  } catch {
    return null;
  }
}

/** Exact size of the envelope a plaintext of `plaintextLength` bytes becomes (`56 + n × entry + plaintext`). */
export function predictEnvelopeSize(recipients: number, plaintextLength: number, mode: SealMode = "hybrid"): number {
  return envelopeSize({ mode, recipients, plaintextLength });
}

export const sha256Hex = (b: Uint8Array): string => sha256(b).slice(2);

export function toBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const randomId = () => bytesToHex(crypto.getRandomValues(new Uint8Array(16))).slice(2);

export interface SplitOptions {
  name: string;
  mime?: string;
  /** Number of recipients (each adds one 1664-byte entry to every envelope). */
  recipients: number;
  mode?: SealMode;
  maxEnvelope?: number;
  sentAt?: string;
  /** Fixed file id (tests); random otherwise. */
  fileId?: string;
}

/**
 * The documents to seal for a file, in posting order. A file that fits one
 * envelope gives a single `file` doc (readable by older inboxes); a larger one
 * gives `[manifest, chunk 0, chunk 1, …]`, each guaranteed to seal to at most
 * `maxEnvelope` bytes.
 */
export function splitFileForSeal(data: Uint8Array, o: SplitOptions): SealedDoc[] {
  const max = o.maxEnvelope ?? MAX_SEAL_ENVELOPE;
  const sentAt = o.sentAt ?? new Date().toISOString();
  const fits = (d: SealedDoc) => predictEnvelopeSize(o.recipients, encodeDoc(d).length, o.mode) <= max;
  const whole = sha256Hex(data);
  const single: SealedDoc = { kind: "file", name: o.name, mime: o.mime, dataB64: toBase64(data), sentAt, file: { id: "", total: 1, sha256: whole, size: data.length } };
  if (fits(single)) return [single];

  const id = o.fileId ?? randomId();
  // Room for base64 data in one chunk: envelope budget minus the chunk's JSON header (worst-case index digits).
  const probe: SealedDoc = { kind: "file-chunk", sentAt, dataB64: "", file: { id, total: 999_999, index: 999_999, sha256: "0".repeat(64) } };
  const room = max - predictEnvelopeSize(o.recipients, encodeDoc(probe).length, o.mode);
  const chunkBytes = Math.floor(room / 4) * 3;
  if (chunkBytes < 1024) throw new Error(`too many recipients (${o.recipients}) for a ${max}-byte envelope`);
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < data.length; i += chunkBytes) chunks.push(data.subarray(i, i + chunkBytes));
  const hashes = chunks.map(sha256Hex);
  const manifest: SealedDoc = {
    kind: "file-manifest",
    name: o.name,
    mime: o.mime,
    sentAt,
    file: { id, total: chunks.length, size: data.length, sha256: whole, chunks: hashes },
  };
  if (!fits(manifest)) throw new Error(`file too large: its manifest (${chunks.length} chunk hashes) does not fit one envelope`);
  return [
    manifest,
    ...chunks.map((c, index): SealedDoc => ({ kind: "file-chunk", sentAt, dataB64: toBase64(c), file: { id, total: chunks.length, index, sha256: hashes[index] } })),
  ];
}

/** One opened envelope, as reassembly needs it. */
export interface OpenedDoc {
  doc: SealedDoc;
  /** Who posted it on the mailbox (msg.sender: cannot be forged). */
  from: string;
  /** Mailbox id, for ordering and reporting. */
  id?: bigint;
}

export interface ReassembledFile {
  fileId: string;
  from: string;
  name: string;
  mime?: string;
  size: number;
  sha256: string;
  total: number;
  /** Chunk indexes not received yet. */
  missing: number[];
  /** Complete and every hash verified. */
  ok: boolean;
  error?: string;
  data?: Uint8Array;
  /** Mailbox ids of the parts used. */
  ids: bigint[];
}

/**
 * Reassemble chunked files from opened envelopes (any order, duplicates and
 * foreign parts tolerated). Single-envelope `file` docs are returned as-is
 * (verified when they carry a hash).
 */
export function reassembleFiles(items: OpenedDoc[]): ReassembledFile[] {
  // Every field comes from a sender: decode defensively so one hostile envelope
  // cannot throw and take the whole inbox down.
  const b64 = (v: unknown): Uint8Array | null => {
    try {
      return fromBase64(typeof v === "string" ? v : "");
    } catch {
      return null;
    }
  };
  const out: ReassembledFile[] = [];
  const groups = new Map<string, { manifest?: OpenedDoc; chunks: OpenedDoc[] }>();
  for (const it of items) {
    const { doc } = it;
    if (doc.kind === "file") {
      const data = b64(doc.dataB64);
      if (!data) {
        out.push({ fileId: `single-${it.id ?? out.length}`, from: it.from, name: String(doc.name ?? "file"), size: 0, sha256: "", total: 1, missing: [], ok: false, error: "invalid base64 payload", ids: it.id !== undefined ? [it.id] : [] });
        continue;
      }
      const h = sha256Hex(data);
      const bad = doc.file?.sha256 && doc.file.sha256 !== h;
      out.push({
        fileId: doc.file?.id || `single-${it.id ?? out.length}`,
        from: it.from,
        name: doc.name ?? "file",
        mime: doc.mime,
        size: data.length,
        sha256: h,
        total: 1,
        missing: [],
        ok: !bad,
        error: bad ? "SHA-256 mismatch" : undefined,
        data: bad ? undefined : data,
        ids: it.id !== undefined ? [it.id] : [],
      });
      continue;
    }
    if ((doc.kind !== "file-manifest" && doc.kind !== "file-chunk") || !doc.file?.id) continue;
    const key = `${it.from.toLowerCase()}|${doc.file.id}`;
    const g = groups.get(key) ?? { chunks: [] };
    if (doc.kind === "file-manifest") g.manifest ??= it;
    else g.chunks.push(it);
    groups.set(key, g);
  }
  for (const [key, g] of groups) {
    const [from, fileId] = key.split("|");
    const m = g.manifest?.doc.file;
    if (!g.manifest || !m || !m.chunks || m.chunks.length !== m.total) {
      out.push({ fileId, from, name: "(manifest missing)", size: 0, sha256: "", total: 0, missing: [], ok: false, error: "manifest not received", ids: g.chunks.flatMap((c) => (c.id !== undefined ? [c.id] : [])) });
      continue;
    }
    const byIndex = new Map<number, { data: Uint8Array; id?: bigint }>();
    for (const c of g.chunks) {
      const idx = c.doc.file?.index;
      if (!Number.isInteger(idx) || idx === undefined || idx < 0 || idx >= m.total || byIndex.has(idx)) continue;
      const data = b64(c.doc.dataB64);
      if (!data) continue;
      // Only a chunk whose hash is the manifest's for that index is accepted (injected or corrupted parts are ignored).
      if (sha256Hex(data) === m.chunks[idx]) byIndex.set(idx, { data, id: c.id });
    }
    const missing = Array.from({ length: m.total }, (_, i) => i).filter((i) => !byIndex.has(i));
    const base = {
      fileId,
      from: g.manifest.from,
      name: g.manifest.doc.name ?? "file",
      mime: g.manifest.doc.mime,
      size: m.size ?? 0,
      sha256: m.sha256 ?? "",
      total: m.total,
      missing,
      ids: [g.manifest.id, ...[...byIndex.values()].map((v) => v.id)].filter((x): x is bigint => x !== undefined),
    };
    if (missing.length) {
      out.push({ ...base, ok: false, error: `${missing.length} of ${m.total} chunks missing or not matching the manifest` });
      continue;
    }
    // The manifest's size must be exactly what the verified chunks add up to,
    // checked before allocating (a hostile size could be negative or 2^53).
    const sum = [...byIndex.values()].reduce((n, v) => n + v.data.length, 0);
    if (!Number.isSafeInteger(m.size) || m.size !== sum) {
      out.push({ ...base, size: sum, ok: false, error: "manifest size does not match its chunks" });
      continue;
    }
    const data = new Uint8Array(sum);
    let off = 0;
    let overflow = false;
    for (let i = 0; i < m.total; i++) {
      const part = byIndex.get(i)!.data;
      if (off + part.length > data.length) {
        overflow = true;
        break;
      }
      data.set(part, off);
      off += part.length;
    }
    const ok = !overflow && off === data.length && sha256Hex(data) === m.sha256;
    out.push({ ...base, ok, error: ok ? undefined : "whole-file SHA-256 or size mismatch", data: ok ? data : undefined });
  }
  return out;
}
