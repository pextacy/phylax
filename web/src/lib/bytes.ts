/**
 * Small browser helpers for bytes: base64, hexdumps and key fingerprints.
 * Nothing here touches secrets; it only formats public data for display.
 */
import { sha3_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "viem";

export const b64 = (u: Uint8Array) => {
  let s = "";
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
};
export const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "")), (ch) => ch.charCodeAt(0));

/** Base64url without padding: safe to paste into chat apps and URLs. */
export const b64url = (u: Uint8Array) => b64(u).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** Classic 16-bytes-per-line hexdump with an ASCII gutter. */
export function hexdump(bytes: Uint8Array, maxBytes = 512): string {
  const n = Math.min(bytes.length, maxBytes);
  const lines: string[] = [];
  for (let off = 0; off < n; off += 16) {
    const row = bytes.subarray(off, Math.min(off + 16, n));
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${off.toString(16).padStart(6, "0")}  ${hex.padEnd(47, " ")}  ${ascii}`);
  }
  if (bytes.length > n) lines.push(`…  ${bytes.length - n} more bytes`);
  return lines.join("\n");
}

/** Hex SHA3-256 of a key: the same digest a QoreSeal recipient card commits to (`mlkemKeySha3`). */
export const sha3Hex = (u: Uint8Array) => bytesToHex(sha3_256(u)).slice(2);

/** A short human-comparable fingerprint: first 16 bytes of SHA3-256, grouped. */
export const fingerprint = (u: Uint8Array) =>
  sha3Hex(u)
    .slice(0, 32)
    .match(/.{4}/g)!
    .join(":");

export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(2)} MB`);

export function duration(seconds: number): string {
  if (!Number.isFinite(seconds)) return "∞";
  const neg = seconds < 0;
  let s = Math.abs(Math.floor(seconds));
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  const out = d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`;
  return neg ? `${out} ago` : out;
}
