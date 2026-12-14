import { createHash } from "node:crypto";
import {
  CallData,
  OutsideExecutionVersion,
  ec,
  hash,
  num,
  outsideExecution,
  typedData,
  uint256,
  type Call,
  type OutsideExecutionOptions,
  type OutsideTransaction,
} from "starknet";
import {
  STARKNET_NETWORKS,
  type AvnuPaymasterPreview,
  type SessionKeyPair,
  type Snip9OutsideExecutionEnvelope,
  type StarknetNetwork,
  type Uint256Split,
} from "./types.js";

export const UINT256_MAX = (1n << 256n) - 1n;
export const FELT252_PRIME = (1n << 251n) + 17n * (1n << 192n) + 1n;
export const ANY_CALLER_FELT = "0x414e595f43414c4c4552"; // shortString 'ANY_CALLER'

/**
 * Normalizes a hex string, decimal string, or bigint into canonical lowercase 0x-prefixed Starknet felt252 hex.
 */
export function normalizeFelt(value: string | bigint | number): string {
  const bn = typeof value === "bigint" ? value : BigInt(value);
  if (bn < 0n || bn >= FELT252_PRIME) {
    throw new RangeError(`Value out of felt252 field range: ${bn.toString()}`);
  }
  return num.toHex(bn).toLowerCase();
}

/**
 * Splits a BigInt into Cairo 2 `u256 { low: u128, high: u128 }` using starknet.js `uint256.bnToUint256`.
 */
export function splitU256(amount: bigint): Uint256Split {
  if (amount < 0n || amount > UINT256_MAX) {
    throw new RangeError(`Amount out of Cairo u256 bounds: ${amount.toString()}`);
  }
  const u = uint256.bnToUint256(amount);
  const lowBn = BigInt(u.low);
  const highBn = BigInt(u.high);
  return {
    low: num.toHex(lowBn),
    high: num.toHex(highBn),
    lowBn,
    highBn,
  };
}

/**
 * Reassembles Cairo 2 `u256 { low, high }` back into a BigInt using starknet.js `uint256.uint256ToBN`.
 */
export function combineU256(low: string | bigint, high: string | bigint): bigint {
  return uint256.uint256ToBN({ low, high });
}

/**
 * Computes the official Starknet entrypoint selector using starknet.js `hash.getSelectorFromName`.
 */
export function computeSelector(entrypointName: string): string {
  return normalizeFelt(hash.getSelectorFromName(entrypointName));
}

/**
 * Computes a dual SHA-256 -> (u128, u128) -> Starknet Poseidon deliverable hash commitment.
 * Matches `MilestoneEscrow::compute_deliverable_commitment(sha256_high, sha256_low)` in Cairo 2.
 */
export function computeSha256PoseidonCommitment(artifact: string | Uint8Array): {
  sha256Hex: string;
  sha256High: bigint;
  sha256Low: bigint;
  poseidonCommitment: string;
} {
  const digest = createHash("sha256").update(artifact).digest("hex");
  const sha256High = BigInt(`0x${digest.slice(0, 32)}`);
  const sha256Low = BigInt(`0x${digest.slice(32, 64)}`);
  const poseidonCommitment = normalizeFelt(
    hash.computePoseidonHashOnElements([sha256High, sha256Low]),
  );
  return {
    sha256Hex: `0x${digest}`,
    sha256High,
    sha256Low,
    poseidonCommitment,
  };
}

/**
 * Computes a deterministic Starknet felt252 intent hash from arbitrary UTF-8 context.
 */
export function computeIntentHash(context: string): string {
  return computeSha256PoseidonCommitment(context).poseidonCommitment;
}

/**
 * Generates or derives a real Stark-curve session keypair via starknet.js `ec.starkCurve`.
 */
export function createSessionKeyPair(privateKeyHex?: string): SessionKeyPair {
  let privHex: string;
  if (privateKeyHex) {
    privHex = num.toHex(BigInt(privateKeyHex));
  } else {
    const raw = ec.starkCurve.utils.randomPrivateKey();
    privHex = num.toHex(ec.starkCurve.grindKey(raw));
  }
  const starkPub = normalizeFelt(ec.starkCurve.getStarkKey(privHex));
  const fullPub = ec.starkCurve.getPublicKey(privHex, true);
  return {
    privateKeyHex: privHex,
    publicKeyHex: starkPub,
    fullPublicKeyHex: `0x${Buffer.from(fullPub).toString("hex")}`,
  };
}

/**
 * Builds a genuine Starknet ERC-20 `transfer(recipient, amount: u256)` Call with split `{ low, high }` calldata.
 */
export function buildErc20TransferCall(
  tokenAddress: string,
  recipient: string,
  amount: bigint,
): Call {
  const u = splitU256(amount);
  const compiled = CallData.compile({
    recipient: normalizeFelt(recipient),
    amount: { low: u.low, high: u.high },
  });
  return {
    contractAddress: normalizeFelt(tokenAddress),
    entrypoint: "transfer",
    calldata: compiled,
  };
}

/**
 * Builds a genuine Starknet Call targeting `SessionPolicyVault.authorize_session_spend(...)`.
 */
export function buildAuthorizeSessionSpendCall(
  vaultAddress: string,
  params: {
    sessionKey: string;
    target: string;
    selector: string;
    amount: bigint;
    nonce: number;
    outsideNonce: string;
    paymaster: string;
    intentHash: string;
  },
): Call {
  const u = splitU256(params.amount);
  const compiled = CallData.compile({
    session_key: normalizeFelt(params.sessionKey),
    target: normalizeFelt(params.target),
    selector: normalizeFelt(params.selector),
    amount: { low: u.low, high: u.high },
    nonce: params.nonce,
    outside_nonce: normalizeFelt(params.outsideNonce),
    paymaster: normalizeFelt(params.paymaster),
    intent_hash: normalizeFelt(params.intentHash),
  });
  return {
    contractAddress: normalizeFelt(vaultAddress),
    entrypoint: "authorize_session_spend",
    calldata: compiled,
  };
}

/**
 * Builds a genuine Starknet Call targeting `MilestoneEscrow.approve_and_release` or `claim_timeout_release`.
 */
export function buildMilestoneReleaseCall(
  escrowAddress: string,
  escrowId: number,
  milestoneIndex: number,
  viaTimeout = false,
): Call {
  return {
    contractAddress: normalizeFelt(escrowAddress),
    entrypoint: viaTimeout ? "claim_timeout_release" : "approve_and_release",
    calldata: CallData.compile({
      escrow_id: escrowId,
      milestone_index: milestoneIndex,
    }),
  };
}

export interface BuildSnip9Params {
  network: StarknetNetwork;
  accountAddress: string;
  sessionKeyPair: SessionKeyPair;
  calls: Call[];
  outsideNonce: string;
  executeAfter: number;
  executeBefore: number;
  caller?: string;
  gaslessMode?: "sponsored_gasfree" | "erc20_gasless_usdc";
}

/**
 * Constructs and signs a real SNIP-9 V2 (`execute_from_outside_v2`) + SNIP-12 Revision 1 TypedData envelope
 * using starknet.js v10 `outsideExecution.getTypedData`, `typedData.getMessageHash`, `ec.starkCurve.sign`,
 * and `outsideExecution.buildExecuteFromOutsideCall`, paired with an AVNU SNIP-29 Paymaster relay preview.
 */
export function buildAndSignSnip9Envelope(params: BuildSnip9Params): Snip9OutsideExecutionEnvelope {
  const netCfg = STARKNET_NETWORKS[params.network];
  const accountAddress = normalizeFelt(params.accountAddress);
  const outsideNonce = normalizeFelt(params.outsideNonce);
  const caller = params.caller ? normalizeFelt(params.caller) : ANY_CALLER_FELT;
  const gaslessMode = params.gaslessMode ?? "sponsored_gasfree";

  const options: OutsideExecutionOptions = {
    caller,
    execute_after: params.executeAfter,
    execute_before: params.executeBefore,
  };

  const outsideCalls = params.calls.map((c) => outsideExecution.getOutsideCall(c));
  const td = outsideExecution.getTypedData(
    netCfg.chainIdHex,
    options,
    outsideNonce,
    params.calls,
    OutsideExecutionVersion.V2,
  );

  const messageHash = normalizeFelt(typedData.getMessageHash(td, accountAddress));
  const sigObj = ec.starkCurve.sign(messageHash, params.sessionKeyPair.privateKeyHex);
  const signature: [string, string] = [
    normalizeFelt(sigObj.r),
    normalizeFelt(sigObj.s),
  ];

  const outsideTransaction: OutsideTransaction = {
    outsideExecution: {
      caller,
      nonce: outsideNonce,
      execute_after: params.executeAfter,
      execute_before: params.executeBefore,
      calls: outsideCalls,
    },
    signature,
    signerAddress: accountAddress,
    version: OutsideExecutionVersion.V2,
  };

  const executeFromOutsideCall = outsideExecution.buildExecuteFromOutsideCall(outsideTransaction)[0];

  const paymasterPreview: AvnuPaymasterPreview = {
    protocol: "SNIP-29",
    provider: "AVNU",
    endpoint: netCfg.avnuPaymasterUrl,
    mode: gaslessMode,
    agentRequiredEthGas: "0",
    agentRequiredStrkGas: "0",
    feeToken: netCfg.usdcAddress,
    jsonRpcRequest: {
      jsonrpc: "2.0",
      id: 1,
      method: "paymaster_executeTransaction",
      params: {
        transaction: {
          type: "INVOKE",
          invoke: {
            user_address: accountAddress,
            typed_data: td,
            signature,
          },
        },
        parameters: {
          version: "0x1",
          fee_mode:
            gaslessMode === "sponsored_gasfree"
              ? { mode: "sponsored" }
              : { mode: "default", gas_token: netCfg.usdcAddress },
        },
      },
    },
  };

  return {
    version: "2",
    network: params.network,
    chainIdHex: netCfg.chainIdHex,
    accountAddress,
    sessionPublicKey: params.sessionKeyPair.publicKeyHex,
    sessionFullPublicKey: params.sessionKeyPair.fullPublicKeyHex,
    caller,
    outsideNonce,
    executeAfter: params.executeAfter,
    executeBefore: params.executeBefore,
    calls: params.calls,
    typedData: td,
    messageHash,
    signature,
    outsideTransaction,
    executeFromOutsideCall,
    paymasterPreview,
  };
}

/**
 * Independently verifies a SNIP-9 V2 envelope:
 * 1. Re-derives the SNIP-12 message hash via `typedData.getMessageHash`
 * 2. Validates execution timestamp window (`executeAfter <= nowUnix <= executeBefore`)
 * 3. Verifies the Stark-curve ECDSA signature against `sessionPublicKey`
 */
export function verifySnip9Envelope(
  envelope: Snip9OutsideExecutionEnvelope,
  nowUnix: number,
): { valid: boolean; reason: string; derivedMessageHash: string } {
  if (envelope.version !== "2") {
    return { valid: false, reason: "UNSUPPORTED_SNIP9_VERSION", derivedMessageHash: "0x0" };
  }
  if (nowUnix < envelope.executeAfter) {
    return { valid: false, reason: "SNIP9_NOT_YET_VALID", derivedMessageHash: envelope.messageHash };
  }
  if (nowUnix > envelope.executeBefore) {
    return { valid: false, reason: "SNIP9_EXPIRED", derivedMessageHash: envelope.messageHash };
  }

  let derivedHash: string;
  try {
    derivedHash = normalizeFelt(
      typedData.getMessageHash(envelope.typedData, envelope.accountAddress),
    );
  } catch {
    return { valid: false, reason: "INVALID_SNIP12_TYPED_DATA", derivedMessageHash: "0x0" };
  }

  if (derivedHash !== normalizeFelt(envelope.messageHash)) {
    return { valid: false, reason: "SNIP12_HASH_MISMATCH", derivedMessageHash: derivedHash };
  }

  try {
    const sig = new ec.starkCurve.Signature(
      BigInt(envelope.signature[0]),
      BigInt(envelope.signature[1]),
    );
    const xHex64 = BigInt(envelope.sessionPublicKey).toString(16).padStart(64, "0");
    // Bind full SEC1 key (if present) strictly to the felt252 x-coordinate stored in Cairo
    if (envelope.sessionFullPublicKey) {
      const fullLower = envelope.sessionFullPublicKey.toLowerCase();
      if (!fullLower.endsWith(xHex64)) {
        return { valid: false, reason: "SESSION_PUBKEY_X_MISMATCH", derivedMessageHash: derivedHash };
      }
      const okFull = ec.starkCurve.verify(sig, derivedHash, fullLower);
      if (!okFull) {
        return { valid: false, reason: "INVALID_STARK_CURVE_SIGNATURE", derivedMessageHash: derivedHash };
      }
    } else {
      // Fallback matching Cairo's `check_ecdsa_signature` (checks even/odd y parity for x-coordinate)
      const okEven = ec.starkCurve.verify(sig, derivedHash, `0x02${xHex64}`);
      const okOdd = okEven || ec.starkCurve.verify(sig, derivedHash, `0x03${xHex64}`);
      if (!okOdd) {
        return { valid: false, reason: "INVALID_STARK_CURVE_SIGNATURE", derivedMessageHash: derivedHash };
      }
    }
  } catch {
    return { valid: false, reason: "SIGNATURE_DECODE_ERROR", derivedMessageHash: derivedHash };
  }

  return { valid: true, reason: "OK", derivedMessageHash: derivedHash };
}
