import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { SignedAuditChain } from "./auditChain.js";
import { SessionPolicyVaultMirror } from "./cairoVaultMirror.js";
import { scanPromptForInjection } from "./promptGuard.js";
import {
  combineU256,
  computeIntentHash,
  computeSelector,
  normalizeFelt,
  verifySnip9Envelope,
} from "./starknetCalls.js";
import {
  STARKNET_NETWORKS,
  type StarknetNetwork,
  type X402Decision,
  type X402PaymentChallenge,
  type X402PaymentProof,
} from "./types.js";

export interface X402GuardConfig {
  network: StarknetNetwork;
  vaultAddress: string;
  payeeAddress: string;
  vault: SessionPolicyVaultMirror;
  auditChain: SignedAuditChain;
  priceMicroUsdc: bigint;
  challengeTtlSecs?: number;
  gaslessMode?: "sponsored_gasfree" | "erc20_gasless_usdc";
  nowProvider?: () => number;
}

export interface X402IncomingRequest {
  resourceId: string;
  agentPromptContext?: string;
  paymentProof?: X402PaymentProof;
}

/**
 * Starknet Native Account Abstraction + SNIP-9 + AVNU Paymaster `x402` HTTP Payment Guard.
 *
 * Implements the full `402 Payment Required -> 200 OK / 403 Forbidden` autonomous agent flow:
 * 1. Prompt-injection & address-redirect firewall (`403` on detection)
 * 2. Challenge issuance when payment proof is absent (`402`)
 * 3. SNIP-9 V2 TypedData + SNIP-12 hash + Stark-curve signature verification (`403` on failure)
 * 4. Calldata recipient/amount/target/selector matching against issued challenge (`403` on mismatch)
 * 5. Cairo `SessionPolicyVault` enforcement (per-tx cap, 24h cap, allowlist, nonce replay, freeze)
 * 6. Append-only Ed25519 + SHA-256 signed audit chain logging for every decision
 */
export class X402StarknetGuard {
  private readonly cfg: X402GuardConfig;
  private readonly netCfg;
  private readonly challenges = new Map<string, X402PaymentChallenge>();
  private readonly vaultAddress: string;
  private readonly payeeAddress: string;
  private readonly allowlistedAddresses: string[];
  private challengeSeq = 0;

  constructor(cfg: X402GuardConfig) {
    this.cfg = cfg;
    this.netCfg = STARKNET_NETWORKS[cfg.network];
    this.vaultAddress = normalizeFelt(cfg.vaultAddress);
    this.payeeAddress = normalizeFelt(cfg.payeeAddress);
    this.allowlistedAddresses = [
      this.netCfg.usdcAddress,
      this.vaultAddress,
      this.payeeAddress,
      this.cfg.vault.owner,
      this.cfg.vault.operator,
      this.netCfg.avnuForwarderAddress,
    ].map((a) => normalizeFelt(a));
  }

  private now(): number {
    return this.cfg.nowProvider ? this.cfg.nowProvider() : Math.floor(Date.now() / 1000);
  }

  public issueChallenge(resourceId: string): X402PaymentChallenge {
    const now = this.now();
    this.challengeSeq += 1;
    const ttl = this.cfg.challengeTtlSecs ?? 300;
    const challengeId =
      "x402_" +
      createHash("sha256")
        .update(`${this.cfg.network}|${resourceId}|${now}|${this.challengeSeq}`)
        .digest("hex")
        .slice(0, 24);

    const challenge: X402PaymentChallenge = {
      scheme: "starknet-snip9-x402-v1",
      network: this.cfg.network,
      chainIdHex: this.netCfg.chainIdHex,
      asset: "USDC",
      tokenContract: normalizeFelt(this.netCfg.usdcAddress),
      vaultContract: this.vaultAddress,
      payeeAddress: this.payeeAddress,
      priceMicroUsdc: this.cfg.priceMicroUsdc.toString(),
      paymasterUrl: this.netCfg.avnuPaymasterUrl,
      gaslessMode: this.cfg.gaslessMode ?? "sponsored_gasfree",
      challengeId,
      expiresAt: now + ttl,
    };
    this.challenges.set(challengeId, challenge);
    return challenge;
  }

  public evaluate(req: X402IncomingRequest): X402Decision {
    const now = this.now();

    // Layer 1: Multi-layer prompt-injection & Starknet address-redirect firewall
    const contextText = req.agentPromptContext ?? "";
    const promptScan = scanPromptForInjection(contextText, this.allowlistedAddresses);
    if (!promptScan.safe) {
      const auditEntry = this.cfg.auditChain.append({
        timestamp: now,
        eventType: "X402_BLOCKED",
        decision: "DENY",
        sessionKey: req.paymentProof?.envelope.sessionPublicKey ?? "0x0",
        amountMicroUsdc: req.paymentProof?.amountMicroUsdc ?? "0",
        receiptHash: "0x0",
        snip9MessageHash: req.paymentProof?.envelope.messageHash ?? "0x0",
        reason: `PROMPT_INJECTION_BLOCKED:${promptScan.findings[0]?.ruleId ?? "UNKNOWN"}`,
        payload: { resourceId: req.resourceId, findings: promptScan.findings },
      });
      return {
        statusCode: 403,
        ok: false,
        code: "PROMPT_INJECTION_BLOCKED",
        promptScan,
        auditEntry,
      };
    }

    // Layer 2: Issue HTTP 402 Payment Required challenge if no proof supplied
    if (!req.paymentProof) {
      const challenge = this.issueChallenge(req.resourceId);
      const auditEntry = this.cfg.auditChain.append({
        timestamp: now,
        eventType: "X402_CHALLENGE",
        decision: "CHALLENGE",
        sessionKey: "0x0",
        amountMicroUsdc: challenge.priceMicroUsdc,
        receiptHash: "0x0",
        snip9MessageHash: "0x0",
        reason: "PAYMENT_REQUIRED",
        payload: { resourceId: req.resourceId, challengeId: challenge.challengeId },
      });
      return {
        statusCode: 402,
        ok: false,
        code: "PAYMENT_REQUIRED",
        challenge,
        promptScan,
        auditEntry,
      };
    }

    const proof = req.paymentProof;
    const challenge = this.challenges.get(proof.challengeId);
    if (!challenge) {
      return this.deny(now, proof, "CHALLENGE_NOT_FOUND", promptScan);
    }
    if (now > challenge.expiresAt) {
      return this.deny(now, proof, "CHALLENGE_EXPIRED", promptScan);
    }

    // Layer 3: Verify SNIP-9 V2 TypedData + SNIP-12 message hash + Stark-curve ECDSA signature
    const sigCheck = verifySnip9Envelope(proof.envelope, now);
    if (!sigCheck.valid) {
      return this.deny(now, proof, sigCheck.reason, promptScan);
    }

    // Layer 4: Verify Starknet calldata matches challenge payee, USDC contract, and price
    const transferCall = proof.envelope.calls.find(
      (c) =>
        normalizeFelt(c.contractAddress) === normalizeFelt(proof.targetContract) &&
        c.entrypoint === proof.entrypoint,
    );
    if (!transferCall) {
      return this.deny(now, proof, "CALL_NOT_PRESENT_IN_SNIP9_ENVELOPE", promptScan);
    }

    const rawCalldata = Array.isArray(transferCall.calldata) ? transferCall.calldata : [];
    const expectedPayee = normalizeFelt(challenge.payeeAddress);
    const proofRecipient = normalizeFelt(proof.recipient);
    if (proofRecipient !== expectedPayee) {
      return this.deny(now, proof, "PAYEE_MISMATCH", promptScan);
    }

    let calldataAmount = BigInt(proof.amountMicroUsdc);
    if (proof.entrypoint === "transfer" && rawCalldata.length >= 3) {
      const cdRecipient = normalizeFelt(String(rawCalldata[0]));
      if (cdRecipient !== expectedPayee) {
        return this.deny(now, proof, "CALLDATA_RECIPIENT_MISMATCH", promptScan);
      }
      const cdAmount = combineU256(String(rawCalldata[1]), String(rawCalldata[2]));
      if (cdAmount !== calldataAmount) {
        return this.deny(now, proof, "CALLDATA_AMOUNT_MISMATCH", promptScan);
      }
      calldataAmount = cdAmount;
    }

    if (calldataAmount < BigInt(challenge.priceMicroUsdc)) {
      return this.deny(now, proof, "INSUFFICIENT_PAYMENT", promptScan);
    }

    // Layer 5: Cairo SessionPolicyVault policy evaluation & atomic state commit
    const selector = computeSelector(proof.entrypoint);
    const intentHash = computeIntentHash(
      `${req.resourceId}|${proof.challengeId}|${contextText}`,
    );

    const policyPreview = this.cfg.vault.previewAuthorization(
      {
        sessionKey: proof.envelope.sessionPublicKey,
        target: proof.targetContract,
        selector,
        amount: calldataAmount,
        nonce: proof.nonce,
        outsideNonce: proof.envelope.outsideNonce,
        paymaster: this.netCfg.avnuForwarderAddress,
        intentHash,
      },
      now,
    );

    if (!policyPreview.allowed) {
      return this.deny(now, proof, policyPreview.reason, promptScan);
    }

    const receipt = this.cfg.vault.authorizeSessionSpend(
      this.cfg.vault.operator,
      {
        sessionKey: proof.envelope.sessionPublicKey,
        target: proof.targetContract,
        selector,
        amount: calldataAmount,
        nonce: proof.nonce,
        outsideNonce: proof.envelope.outsideNonce,
        paymaster: this.netCfg.avnuForwarderAddress,
        intentHash,
      },
      now,
    );

    // Consume challenge after single settlement
    this.challenges.delete(proof.challengeId);

    const auditEntry = this.cfg.auditChain.append({
      timestamp: now,
      eventType: "X402_SETTLED",
      decision: "ALLOW",
      sessionKey: receipt.sessionKey,
      amountMicroUsdc: receipt.amount.toString(),
      receiptHash: receipt.receiptHash,
      snip9MessageHash: proof.envelope.messageHash,
      reason: "OK",
      payload: {
        resourceId: req.resourceId,
        challengeId: proof.challengeId,
        receiptId: receipt.receiptId,
        paymasterMode: proof.envelope.paymasterPreview.mode,
      },
    });

    return {
      statusCode: 200,
      ok: true,
      code: "SETTLED",
      receipt,
      paymasterPreview: proof.envelope.paymasterPreview,
      promptScan,
      auditEntry,
      resourcePayload: {
        resourceId: req.resourceId,
        network: this.cfg.network,
        settlementAsset: "USDC",
        agentGasRequired: "0 ETH / 0 STRK (SNIP-9 + AVNU Paymaster)",
        receiptHash: receipt.receiptHash,
        data: {
          status: "unlocked",
          verifiedBy: "StarkAgentVault SessionPolicyVault",
          timestamp: now,
        },
      },
    };
  }

  private deny(
    now: number,
    proof: X402PaymentProof,
    reason: string,
    promptScan: ReturnType<typeof scanPromptForInjection>,
  ): X402Decision {
    const auditEntry = this.cfg.auditChain.append({
      timestamp: now,
      eventType: "X402_BLOCKED",
      decision: "DENY",
      sessionKey: proof.envelope.sessionPublicKey,
      amountMicroUsdc: proof.amountMicroUsdc,
      receiptHash: "0x0",
      snip9MessageHash: proof.envelope.messageHash,
      reason,
      payload: { challengeId: proof.challengeId, entrypoint: proof.entrypoint },
    });
    return {
      statusCode: 403,
      ok: false,
      code: reason,
      promptScan,
      auditEntry,
    };
  }

  /**
   * Standard Node HTTP request handler for Express / raw `node:http` servers.
   * Reads `x-agent-prompt` and `x-starknet-x402-payment` (base64 JSON) headers.
   */
  public handleNodeHttp = (req: IncomingMessage, res: ServerResponse): void => {
    const resourceId = req.url ?? "/";
    const promptHeader = req.headers["x-agent-prompt"];
    const agentPromptContext = Array.isArray(promptHeader)
      ? promptHeader.join(" ")
      : (promptHeader ?? "");

    const paymentHeader = req.headers["x-starknet-x402-payment"];
    let paymentProof: X402PaymentProof | undefined;
    if (paymentHeader) {
      const raw = Array.isArray(paymentHeader) ? paymentHeader[0] : paymentHeader;
      try {
        const decoded = Buffer.from(raw, "base64").toString("utf8");
        paymentProof = JSON.parse(decoded) as X402PaymentProof;
      } catch {
        res.statusCode = 403;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ ok: false, code: "MALFORMED_PAYMENT_HEADER" }));
        return;
      }
    }

    const decision = this.evaluate({ resourceId, agentPromptContext, paymentProof });
    res.statusCode = decision.statusCode;
    res.setHeader("content-type", "application/json");
    if (decision.challenge) {
      res.setHeader("x-payment-required", JSON.stringify(decision.challenge));
    }
    res.end(
      JSON.stringify(decision, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
    );
  };

  public createHttpServer(): Server {
    return createServer(this.handleNodeHttp);
  }
}
