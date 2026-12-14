import { hash } from "starknet";
import { computeSha256PoseidonCommitment, normalizeFelt, splitU256, UINT256_MAX } from "./starknetCalls.js";
import type {
  AuthorizedSpendReceipt,
  ConservationCheck,
  EscrowDeal,
  MilestoneTranche,
  PolicyEvaluationResult,
  SessionPolicy,
  SessionSpendRequest,
} from "./types.js";

export const EPOCH_SECONDS = 86_400;
export const BPS_DENOMINATOR = 10_000n;
export const MAX_MILESTONES = 10;

/**
 * Deterministic isomorphic TypeScript mirror of `cairo/src/session_policy_vault.cairo`.
 * Uses real Starknet Poseidon hashing (`hash.computePoseidonHashOnElements`) and exact Cairo `u256` bounds.
 */
export class SessionPolicyVaultMirror {
  public readonly owner: string;
  public operator: string;
  public readonly usdcToken: string;
  private frozen = false;
  private readonly sessions = new Map<string, SessionPolicy>();
  private readonly allowedCalls = new Map<string, boolean>();
  private readonly usedOutsideNonces = new Map<string, boolean>();
  private receiptCount = 0;
  private readonly receiptHashes = new Map<number, string>();
  private readonly receipts: AuthorizedSpendReceipt[] = [];

  constructor(owner: string, operator: string, usdcToken: string) {
    this.owner = normalizeFelt(owner);
    this.operator = normalizeFelt(operator);
    this.usdcToken = normalizeFelt(usdcToken);
    if (this.owner === "0x0" || this.operator === "0x0" || this.usdcToken === "0x0") {
      throw new Error("ZERO_ADDRESS_NOT_ALLOWED");
    }
  }

  private assertOwner(caller: string): void {
    if (normalizeFelt(caller) !== this.owner) {
      throw new Error("ONLY_OWNER");
    }
  }

  private assertOwnerOrOperator(caller: string): void {
    const c = normalizeFelt(caller);
    if (c !== this.owner && c !== this.operator) {
      throw new Error("ONLY_OWNER_OR_OPERATOR");
    }
  }

  private allowKey(sessionKey: string, target: string, selector: string): string {
    return `${normalizeFelt(sessionKey)}|${normalizeFelt(target)}|${normalizeFelt(selector)}`;
  }

  private outsideNonceKey(sessionKey: string, outsideNonce: string): string {
    return `${normalizeFelt(sessionKey)}|${normalizeFelt(outsideNonce)}`;
  }

  public registerSession(
    caller: string,
    params: {
      sessionKey: string;
      maxPerTx: bigint;
      maxDaily24h: bigint;
      validAfter: number;
      validUntil: number;
      nowUnix: number;
    },
  ): SessionPolicy {
    this.assertOwner(caller);
    const key = normalizeFelt(params.sessionKey);
    if (key === "0x0") throw new Error("SESSION_KEY_ZERO");
    if (params.maxPerTx <= 0n || params.maxPerTx > UINT256_MAX) throw new Error("PER_TX_CAP_INVALID");
    if (params.maxDaily24h < params.maxPerTx || params.maxDaily24h > UINT256_MAX) {
      throw new Error("DAILY_LT_PER_TX");
    }
    if (params.validUntil <= params.validAfter) throw new Error("INVALID_WINDOW");

    const policy: SessionPolicy = {
      sessionKey: key,
      active: true,
      revoked: false,
      maxPerTx: params.maxPerTx,
      maxDaily24h: params.maxDaily24h,
      spentInEpoch: 0n,
      currentEpoch: Math.floor(params.nowUnix / EPOCH_SECONDS),
      validAfter: params.validAfter,
      validUntil: params.validUntil,
      lastNonce: 0,
      totalSpent: 0n,
      txCount: 0,
    };
    this.sessions.set(key, policy);
    return { ...policy };
  }

  public setAllowedTargetSelector(
    caller: string,
    sessionKey: string,
    target: string,
    selector: string,
    allowed: boolean,
  ): void {
    this.assertOwner(caller);
    const k = normalizeFelt(sessionKey);
    const t = normalizeFelt(target);
    const s = normalizeFelt(selector);
    if (k === "0x0" || t === "0x0" || s === "0x0") {
      throw new Error("ZERO_POLICY_PARAM");
    }
    this.allowedCalls.set(this.allowKey(k, t, s), allowed);
  }

  public revokeSession(caller: string, sessionKey: string): void {
    this.assertOwnerOrOperator(caller);
    const key = normalizeFelt(sessionKey);
    const policy = this.sessions.get(key);
    if (!policy || !policy.active) throw new Error("SESSION_NOT_FOUND");
    policy.active = false;
    policy.revoked = true;
  }

  public setFrozen(caller: string, freeze: boolean): void {
    this.assertOwnerOrOperator(caller);
    this.frozen = freeze;
  }

  public isFrozen(): boolean {
    return this.frozen;
  }

  public isTargetSelectorAllowed(sessionKey: string, target: string, selector: string): boolean {
    return this.allowedCalls.get(this.allowKey(sessionKey, target, selector)) === true;
  }

  public getSession(sessionKey: string): SessionPolicy | undefined {
    const p = this.sessions.get(normalizeFelt(sessionKey));
    return p ? { ...p } : undefined;
  }

  public getRemainingDailyAllowance(sessionKey: string, nowUnix: number): bigint {
    const policy = this.sessions.get(normalizeFelt(sessionKey));
    if (!policy || !policy.active || policy.revoked) return 0n;
    const epoch = Math.floor(nowUnix / EPOCH_SECONDS);
    if (epoch > policy.currentEpoch) return policy.maxDaily24h;
    if (policy.spentInEpoch >= policy.maxDaily24h) return 0n;
    return policy.maxDaily24h - policy.spentInEpoch;
  }

  public previewAuthorization(req: SessionSpendRequest, nowUnix: number): PolicyEvaluationResult {
    if (this.frozen) {
      return { allowed: false, reason: "VAULT_FROZEN", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    const key = normalizeFelt(req.sessionKey);
    const policy = this.sessions.get(key);
    if (!policy || !policy.active || policy.revoked) {
      return { allowed: false, reason: "SESSION_INACTIVE", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (nowUnix < policy.validAfter) {
      return { allowed: false, reason: "SESSION_NOT_STARTED", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (nowUnix > policy.validUntil) {
      return { allowed: false, reason: "SESSION_EXPIRED", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (!this.isTargetSelectorAllowed(key, req.target, req.selector)) {
      return { allowed: false, reason: "TARGET_SELECTOR_DENIED", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (req.amount <= 0n || req.amount > UINT256_MAX) {
      return { allowed: false, reason: "AMOUNT_ZERO", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (req.amount > policy.maxPerTx) {
      return { allowed: false, reason: "EXCEEDS_PER_TX_CAP", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (req.nonce !== policy.lastNonce + 1) {
      return { allowed: false, reason: "NONCE_MISMATCH", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    const outsideNonce = normalizeFelt(req.outsideNonce);
    if (outsideNonce === "0x0") {
      return { allowed: false, reason: "OUTSIDE_NONCE_ZERO", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }
    if (this.usedOutsideNonces.get(this.outsideNonceKey(key, outsideNonce)) === true) {
      return { allowed: false, reason: "OUTSIDE_NONCE_REPLAY", epoch: 0, epochSpentAfter: 0n, remainingDailyAfter: 0n };
    }

    const epoch = Math.floor(nowUnix / EPOCH_SECONDS);
    const effectiveEpochSpent = epoch > policy.currentEpoch ? 0n : policy.spentInEpoch;
    const newEpochSpent = effectiveEpochSpent + req.amount;
    if (newEpochSpent > policy.maxDaily24h) {
      return {
        allowed: false,
        reason: "EXCEEDS_24H_CAP",
        epoch,
        epochSpentAfter: effectiveEpochSpent,
        remainingDailyAfter: policy.maxDaily24h - effectiveEpochSpent,
      };
    }

    return {
      allowed: true,
      reason: "OK",
      epoch,
      epochSpentAfter: newEpochSpent,
      remainingDailyAfter: policy.maxDaily24h - newEpochSpent,
    };
  }

  public authorizeSessionSpend(
    caller: string,
    req: SessionSpendRequest,
    nowUnix: number,
  ): AuthorizedSpendReceipt {
    this.assertOwnerOrOperator(caller);
    const evalResult = this.previewAuthorization(req, nowUnix);
    if (!evalResult.allowed) {
      throw new Error(evalResult.reason);
    }

    const key = normalizeFelt(req.sessionKey);
    const target = normalizeFelt(req.target);
    const selector = normalizeFelt(req.selector);
    const outsideNonce = normalizeFelt(req.outsideNonce);
    const paymaster = normalizeFelt(req.paymaster);
    const intentHash = normalizeFelt(req.intentHash);

    const policy = this.sessions.get(key)!;
    policy.currentEpoch = evalResult.epoch;
    policy.spentInEpoch = evalResult.epochSpentAfter;
    policy.lastNonce = req.nonce;
    policy.totalSpent += req.amount;
    policy.txCount += 1;

    this.usedOutsideNonces.set(this.outsideNonceKey(key, outsideNonce), true);

    this.receiptCount += 1;
    const receiptId = this.receiptCount;
    const u = splitU256(req.amount);

    // Identical field ordering to Cairo 2 `SessionPolicyVault::authorize_session_spend`
    const receiptHash = normalizeFelt(
      hash.computePoseidonHashOnElements([
        BigInt(receiptId),
        BigInt(key),
        BigInt(target),
        BigInt(selector),
        u.lowBn,
        u.highBn,
        BigInt(req.nonce),
        BigInt(outsideNonce),
        BigInt(paymaster),
        BigInt(nowUnix),
        BigInt(intentHash),
      ]),
    );

    this.receiptHashes.set(receiptId, receiptHash);
    const receipt: AuthorizedSpendReceipt = {
      receiptId,
      sessionKey: key,
      target,
      selector,
      amount: req.amount,
      nonce: req.nonce,
      outsideNonce,
      paymaster,
      epoch: evalResult.epoch,
      epochSpentAfter: evalResult.epochSpentAfter,
      intentHash,
      receiptHash,
      timestamp: nowUnix,
    };
    this.receipts.push(receipt);
    return receipt;
  }

  public getReceiptCount(): number {
    return this.receiptCount;
  }

  public getReceiptHash(receiptId: number): string | undefined {
    return this.receiptHashes.get(receiptId);
  }

  public getReceipts(): readonly AuthorizedSpendReceipt[] {
    return this.receipts;
  }
}

/**
 * Deterministic isomorphic TypeScript mirror of `cairo/src/milestone_escrow.cairo`.
 * Guarantees exact `u256` integer conservation (`0` dust) and anti-ghosting timeout release.
 */
export class MilestoneEscrowMirror {
  public readonly arbiter: string;
  private escrowCount = 0;
  private readonly deals = new Map<number, EscrowDeal>();

  constructor(arbiter: string) {
    this.arbiter = normalizeFelt(arbiter);
    if (this.arbiter === "0x0") throw new Error("ARBITER_ZERO");
  }

  public createEscrow(
    payer: string,
    params: {
      payee: string;
      token: string;
      totalFunded: bigint;
      reviewWindowSecs: number;
      bpsSplits: number[];
      expectedHashes?: string[];
    },
  ): EscrowDeal {
    const normPayer = normalizeFelt(payer);
    const normPayee = normalizeFelt(params.payee);
    const normToken = normalizeFelt(params.token);
    if (normPayer === "0x0" || normPayee === "0x0" || normToken === "0x0") {
      throw new Error("ZERO_ADDRESS");
    }
    if (params.totalFunded <= 0n || params.totalFunded > UINT256_MAX) {
      throw new Error("AMOUNT_INVALID");
    }
    if (params.reviewWindowSecs < 60) {
      throw new Error("WINDOW_TOO_SHORT");
    }
    const count = params.bpsSplits.length;
    if (count < 1 || count > MAX_MILESTONES) {
      throw new Error("INVALID_MILESTONE_COUNT");
    }
    const expected = params.expectedHashes ?? params.bpsSplits.map(() => "0x0");
    if (expected.length !== count) {
      throw new Error("HASH_LEN_MISMATCH");
    }

    const bpsSum = params.bpsSplits.reduce((acc, b) => {
      if (!Number.isInteger(b) || b <= 0) throw new Error("BPS_ZERO");
      return acc + b;
    }, 0);
    if (BigInt(bpsSum) !== BPS_DENOMINATOR) {
      throw new Error("BPS_SUM_NOT_10000");
    }

    const milestones: MilestoneTranche[] = [];
    let allocatedSoFar = 0n;
    for (let i = 0; i < count; i++) {
      const bps = params.bpsSplits[i];
      let allocatedAmount: bigint;
      if (i === count - 1) {
        allocatedAmount = params.totalFunded - allocatedSoFar;
      } else {
        allocatedAmount = (params.totalFunded * BigInt(bps)) / BPS_DENOMINATOR;
        allocatedSoFar += allocatedAmount;
      }
      milestones.push({
        index: i,
        bps,
        allocatedAmount,
        expectedDeliverableHash: normalizeFelt(expected[i]),
        submittedDeliverableHash: "0x0",
        submittedAt: 0,
        released: false,
      });
    }

    this.escrowCount += 1;
    const deal: EscrowDeal = {
      escrowId: this.escrowCount,
      payer: normPayer,
      payee: normPayee,
      token: normToken,
      totalFunded: params.totalFunded,
      totalReleased: 0n,
      reviewWindowSecs: params.reviewWindowSecs,
      disputed: false,
      finalized: false,
      milestones,
    };
    this.deals.set(deal.escrowId, deal);
    return deal;
  }

  public submitDeliverable(
    caller: string,
    escrowId: number,
    milestoneIndex: number,
    artifact: string | Uint8Array,
    nowUnix: number,
  ): { commitment: string; sha256Hex: string } {
    const deal = this.deals.get(escrowId);
    if (!deal) throw new Error("ESCROW_NOT_FOUND");
    if (normalizeFelt(caller) !== deal.payee) throw new Error("ONLY_PAYEE");
    if (deal.disputed) throw new Error("ESCROW_DISPUTED");
    const tranche = deal.milestones[milestoneIndex];
    if (!tranche) throw new Error("INDEX_OUT_OF_RANGE");
    if (tranche.released) throw new Error("ALREADY_RELEASED");

    const { poseidonCommitment, sha256Hex } = computeSha256PoseidonCommitment(artifact);
    if (
      tranche.expectedDeliverableHash !== "0x0" &&
      tranche.expectedDeliverableHash !== poseidonCommitment
    ) {
      throw new Error("DELIVERABLE_HASH_MISMATCH");
    }

    tranche.submittedDeliverableHash = poseidonCommitment;
    tranche.submittedAt = nowUnix;
    return { commitment: poseidonCommitment, sha256Hex };
  }

  public approveAndRelease(caller: string, escrowId: number, milestoneIndex: number): bigint {
    const deal = this.deals.get(escrowId);
    if (!deal) throw new Error("ESCROW_NOT_FOUND");
    if (normalizeFelt(caller) !== deal.payer) throw new Error("ONLY_PAYER");
    return this.executeRelease(deal, milestoneIndex);
  }

  public claimTimeoutRelease(
    caller: string,
    escrowId: number,
    milestoneIndex: number,
    nowUnix: number,
  ): bigint {
    const deal = this.deals.get(escrowId);
    if (!deal) throw new Error("ESCROW_NOT_FOUND");
    if (normalizeFelt(caller) !== deal.payee) throw new Error("ONLY_PAYEE");
    if (deal.disputed) throw new Error("ESCROW_DISPUTED");
    const tranche = deal.milestones[milestoneIndex];
    if (!tranche) throw new Error("INDEX_OUT_OF_RANGE");
    if (tranche.submittedAt <= 0) throw new Error("DELIVERABLE_NOT_SUBMITTED");
    if (nowUnix < tranche.submittedAt + deal.reviewWindowSecs) {
      throw new Error("REVIEW_WINDOW_ACTIVE");
    }
    return this.executeRelease(deal, milestoneIndex);
  }

  public raiseDispute(caller: string, escrowId: number): void {
    const deal = this.deals.get(escrowId);
    if (!deal) throw new Error("ESCROW_NOT_FOUND");
    if (deal.finalized) throw new Error("ESCROW_FINALIZED");
    const c = normalizeFelt(caller);
    if (c !== deal.payer && c !== deal.payee) throw new Error("ONLY_PARTY");
    deal.disputed = true;
  }

  public resolveDispute(caller: string, escrowId: number, releaseToPayee: boolean): bigint {
    if (normalizeFelt(caller) !== this.arbiter) throw new Error("ONLY_ARBITER");
    const deal = this.deals.get(escrowId);
    if (!deal) throw new Error("ESCROW_NOT_FOUND");
    if (!deal.disputed) throw new Error("NOT_DISPUTED");
    if (deal.finalized) throw new Error("ESCROW_FINALIZED");

    const remaining = deal.totalFunded - deal.totalReleased;
    if (releaseToPayee) {
      deal.totalReleased = deal.totalFunded;
      for (const m of deal.milestones) {
        m.released = true;
      }
    }
    deal.disputed = false;
    deal.finalized = true;
    return remaining;
  }

  private executeRelease(deal: EscrowDeal, milestoneIndex: number): bigint {
    if (deal.disputed) throw new Error("ESCROW_DISPUTED");
    if (deal.finalized) throw new Error("ESCROW_FINALIZED");
    const tranche = deal.milestones[milestoneIndex];
    if (!tranche) throw new Error("INDEX_OUT_OF_RANGE");
    if (tranche.submittedAt <= 0) throw new Error("DELIVERABLE_NOT_SUBMITTED");
    if (tranche.released) throw new Error("ALREADY_RELEASED");

    tranche.released = true;
    deal.totalReleased += tranche.allocatedAmount;
    if (deal.totalReleased === deal.totalFunded) {
      deal.finalized = true;
    }
    return tranche.allocatedAmount;
  }

  public verifyConservation(escrowId: number): ConservationCheck {
    const deal = this.deals.get(escrowId);
    if (!deal) throw new Error("ESCROW_NOT_FOUND");
    const sumAllocated = deal.milestones.reduce((acc, m) => acc + m.allocatedAmount, 0n);
    const remainingLocked = deal.totalFunded - deal.totalReleased;
    const dust = deal.totalFunded - sumAllocated;
    const conserved =
      dust === 0n &&
      sumAllocated === deal.totalFunded &&
      deal.totalReleased + remainingLocked === deal.totalFunded;
    return {
      totalFunded: deal.totalFunded,
      totalReleased: deal.totalReleased,
      remainingLocked,
      sumAllocated,
      dust,
      conserved,
    };
  }

  public getDeal(escrowId: number): EscrowDeal | undefined {
    return this.deals.get(escrowId);
  }
}
