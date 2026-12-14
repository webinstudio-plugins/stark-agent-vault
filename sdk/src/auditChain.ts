import { createHash, generateKeyPairSync, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import type { AuditChainEntry, AuditVerifyResult } from "./types.js";

export const GENESIS_PREV_HASH = "0x" + "0".repeat(64);

export interface AuditAppendInput {
  timestamp: number;
  eventType: AuditChainEntry["eventType"];
  decision: AuditChainEntry["decision"];
  sessionKey: string;
  amountMicroUsdc: string;
  receiptHash: string;
  snip9MessageHash: string;
  reason: string;
  payload: unknown;
}

function canonicalPayloadHash(payload: unknown): string {
  const serialized = JSON.stringify(payload ?? {});
  return "0x" + createHash("sha256").update(serialized).digest("hex");
}

function computeEntryHash(fields: Omit<AuditChainEntry, "entryHash" | "signatureBase64">): string {
  const canonical = JSON.stringify([
    fields.index,
    fields.timestamp,
    fields.prevHash,
    fields.eventType,
    fields.decision,
    fields.sessionKey,
    fields.amountMicroUsdc,
    fields.receiptHash,
    fields.snip9MessageHash,
    fields.reason,
    fields.payloadHash,
  ]);
  return "0x" + createHash("sha256").update(canonical).digest("hex");
}

/**
 * Cryptographic append-only SHA-256 + Ed25519 signed audit chain for StarkAgentVault receipts.
 */
export class SignedAuditChain {
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly entries: AuditChainEntry[] = [];

  constructor(keyPair?: { privateKey: KeyObject; publicKey: KeyObject }) {
    if (keyPair) {
      this.privateKey = keyPair.privateKey;
      this.publicKey = keyPair.publicKey;
    } else {
      const generated = generateKeyPairSync("ed25519");
      this.privateKey = generated.privateKey;
      this.publicKey = generated.publicKey;
    }
  }

  public getPublicKeyPem(): string {
    return this.publicKey.export({ type: "spki", format: "pem" }).toString();
  }

  public append(input: AuditAppendInput): AuditChainEntry {
    const index = this.entries.length;
    const prevHash = index === 0 ? GENESIS_PREV_HASH : this.entries[index - 1].entryHash;
    const payloadHash = canonicalPayloadHash(input.payload);

    const base: Omit<AuditChainEntry, "entryHash" | "signatureBase64"> = {
      index,
      timestamp: input.timestamp,
      prevHash,
      eventType: input.eventType,
      decision: input.decision,
      sessionKey: input.sessionKey,
      amountMicroUsdc: input.amountMicroUsdc,
      receiptHash: input.receiptHash,
      snip9MessageHash: input.snip9MessageHash,
      reason: input.reason,
      payloadHash,
    };

    const entryHash = computeEntryHash(base);
    const sigBuf = edSign(null, Buffer.from(entryHash, "utf8"), this.privateKey);
    const entry: AuditChainEntry = {
      ...base,
      entryHash,
      signatureBase64: sigBuf.toString("base64"),
    };
    this.entries.push(entry);
    return entry;
  }

  public getEntries(): AuditChainEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  public exportBundle(): {
    version: "stark-agent-vault-audit-v1";
    algorithm: "SHA-256+Ed25519";
    publicKeyPem: string;
    entries: AuditChainEntry[];
  } {
    return {
      version: "stark-agent-vault-audit-v1",
      algorithm: "SHA-256+Ed25519",
      publicKeyPem: this.getPublicKeyPem(),
      entries: this.getEntries(),
    };
  }
}

/**
 * Verifies every link, SHA-256 hash, and Ed25519 signature in an exported audit chain.
 * Pinpoints the exact index and root cause if any field or link was tampered with.
 */
export function verifyAuditChain(
  entries: readonly AuditChainEntry[],
  publicKeyPem: string,
): AuditVerifyResult {
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.index !== i) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtIndex: i,
        failureReason: `INDEX_MISMATCH_EXPECTED_${i}_GOT_${e.index}`,
      };
    }

    const expectedPrev = i === 0 ? GENESIS_PREV_HASH : entries[i - 1].entryHash;
    if (e.prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtIndex: i,
        failureReason: "PREV_HASH_LINK_BROKEN",
      };
    }

    const recomputedHash = computeEntryHash({
      index: e.index,
      timestamp: e.timestamp,
      prevHash: e.prevHash,
      eventType: e.eventType,
      decision: e.decision,
      sessionKey: e.sessionKey,
      amountMicroUsdc: e.amountMicroUsdc,
      receiptHash: e.receiptHash,
      snip9MessageHash: e.snip9MessageHash,
      reason: e.reason,
      payloadHash: e.payloadHash,
    });

    if (recomputedHash !== e.entryHash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtIndex: i,
        failureReason: "ENTRY_HASH_TAMPERED",
      };
    }

    const sigOk = edVerify(
      null,
      Buffer.from(e.entryHash, "utf8"),
      publicKeyPem,
      Buffer.from(e.signatureBase64, "base64"),
    );
    if (!sigOk) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtIndex: i,
        failureReason: "ED25519_SIGNATURE_INVALID",
      };
    }
  }

  return {
    valid: true,
    totalEntries: entries.length,
    brokenAtIndex: null,
    failureReason: null,
  };
}
