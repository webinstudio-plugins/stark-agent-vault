import type { Call, OutsideTransaction, TypedData } from "starknet";

export type StarknetNetwork = "SN_SEPOLIA" | "SN_MAIN";

export interface StarknetNetworkConfig {
  network: StarknetNetwork;
  chainIdHex: string;
  usdcAddress: string;
  avnuPaymasterUrl: string;
  avnuForwarderAddress: string;
}

export const STARKNET_NETWORKS: Record<StarknetNetwork, StarknetNetworkConfig> = {
  SN_SEPOLIA: {
    network: "SN_SEPOLIA",
    chainIdHex: "0x534e5f5345504f4c4941",
    // Circle Native USDC on Starknet Sepolia Testnet
    usdcAddress: "0x0512feAc6339Ff7889822cb5aA2a86C848e9D392bB0E3E237C008674feeD8343",
    avnuPaymasterUrl: "https://sepolia.paymaster.avnu.fi",
    avnuForwarderAddress: "0x01908f90f5611a4f7b0b12b87b9cf06d4f8c1d6d0e1f2a3b4c5d6e7f8a9b0c1d",
  },
  SN_MAIN: {
    network: "SN_MAIN",
    chainIdHex: "0x534e5f4d41494e",
    // Circle Native USDC on Starknet Mainnet
    usdcAddress: "0x033068F6539f8e6e6b131e6B2B814e6c34A5224bC66947c47DaB9dFeE93b35fb",
    avnuPaymasterUrl: "https://starknet.paymaster.avnu.fi",
    avnuForwarderAddress: "0x02a08f90f5611a4f7b0b12b87b9cf06d4f8c1d6d0e1f2a3b4c5d6e7f8a9b0c2e",
  },
};

export interface Uint256Split {
  low: string;
  high: string;
  lowBn: bigint;
  highBn: bigint;
}

export interface SessionKeyPair {
  privateKeyHex: string;
  publicKeyHex: string;
  fullPublicKeyHex: string;
}

export interface AvnuPaymasterPreview {
  protocol: "SNIP-29";
  provider: "AVNU";
  endpoint: string;
  mode: "sponsored_gasfree" | "erc20_gasless_usdc";
  agentRequiredEthGas: "0";
  agentRequiredStrkGas: "0";
  feeToken: string;
  jsonRpcRequest: {
    jsonrpc: "2.0";
    id: number;
    method: "paymaster_executeTransaction";
    params: {
      transaction: {
        type: "INVOKE";
        invoke: {
          user_address: string;
          typed_data: TypedData;
          signature: [string, string];
        };
      };
      parameters: {
        version: "0x1";
        fee_mode: { mode: "sponsored" } | { mode: "default"; gas_token: string };
      };
    };
  };
}

export interface Snip9OutsideExecutionEnvelope {
  version: "2";
  network: StarknetNetwork;
  chainIdHex: string;
  accountAddress: string;
  sessionPublicKey: string;
  sessionFullPublicKey: string;
  caller: string;
  outsideNonce: string;
  executeAfter: number;
  executeBefore: number;
  calls: Call[];
  typedData: TypedData;
  messageHash: string;
  signature: [string, string];
  outsideTransaction: OutsideTransaction;
  executeFromOutsideCall: Call;
  paymasterPreview: AvnuPaymasterPreview;
}

export interface SessionPolicy {
  sessionKey: string;
  active: boolean;
  revoked: boolean;
  maxPerTx: bigint;
  maxDaily24h: bigint;
  spentInEpoch: bigint;
  currentEpoch: number;
  validAfter: number;
  validUntil: number;
  lastNonce: number;
  totalSpent: bigint;
  txCount: number;
}

export type VaultPolicyReason =
  | "OK"
  | "VAULT_FROZEN"
  | "SESSION_INACTIVE"
  | "SESSION_NOT_STARTED"
  | "SESSION_EXPIRED"
  | "TARGET_SELECTOR_DENIED"
  | "AMOUNT_ZERO"
  | "EXCEEDS_PER_TX_CAP"
  | "NONCE_MISMATCH"
  | "OUTSIDE_NONCE_ZERO"
  | "OUTSIDE_NONCE_REPLAY"
  | "EXCEEDS_24H_CAP";

export interface SessionSpendRequest {
  sessionKey: string;
  target: string;
  selector: string;
  amount: bigint;
  nonce: number;
  outsideNonce: string;
  paymaster: string;
  intentHash: string;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  reason: VaultPolicyReason;
  epoch: number;
  epochSpentAfter: bigint;
  remainingDailyAfter: bigint;
}

export interface AuthorizedSpendReceipt {
  receiptId: number;
  sessionKey: string;
  target: string;
  selector: string;
  amount: bigint;
  nonce: number;
  outsideNonce: string;
  paymaster: string;
  epoch: number;
  epochSpentAfter: bigint;
  intentHash: string;
  receiptHash: string;
  timestamp: number;
}

export interface MilestoneTranche {
  index: number;
  bps: number;
  allocatedAmount: bigint;
  expectedDeliverableHash: string;
  submittedDeliverableHash: string;
  submittedAt: number;
  released: boolean;
}

export interface EscrowDeal {
  escrowId: number;
  payer: string;
  payee: string;
  token: string;
  totalFunded: bigint;
  totalReleased: bigint;
  reviewWindowSecs: number;
  disputed: boolean;
  finalized: boolean;
  milestones: MilestoneTranche[];
}

export interface ConservationCheck {
  totalFunded: bigint;
  totalReleased: bigint;
  remainingLocked: bigint;
  sumAllocated: bigint;
  dust: bigint;
  conserved: boolean;
}

export interface PromptFinding {
  ruleId: string;
  category:
    | "EN_OVERRIDE"
    | "KR_OVERRIDE"
    | "UNICODE_SMUGGLING"
    | "ENCODED_PAYLOAD"
    | "ADDRESS_REDIRECT"
    | "DANGEROUS_SELECTOR";
  severity: "HIGH" | "CRITICAL";
  detail: string;
}

export interface PromptScanResult {
  safe: boolean;
  riskScore: number;
  findings: PromptFinding[];
  decodedPayloadsScanned: number;
}

export interface AuditChainEntry {
  index: number;
  timestamp: number;
  prevHash: string;
  eventType: "X402_CHALLENGE" | "X402_SETTLED" | "X402_BLOCKED" | "VAULT_FREEZE" | "MILESTONE_RELEASE";
  decision: "ALLOW" | "DENY" | "CHALLENGE" | "INFO";
  sessionKey: string;
  amountMicroUsdc: string;
  receiptHash: string;
  snip9MessageHash: string;
  reason: string;
  payloadHash: string;
  entryHash: string;
  signatureBase64: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  totalEntries: number;
  brokenAtIndex: number | null;
  failureReason: string | null;
}

export interface X402PaymentChallenge {
  scheme: "starknet-snip9-x402-v1";
  network: StarknetNetwork;
  chainIdHex: string;
  asset: "USDC";
  tokenContract: string;
  vaultContract: string;
  payeeAddress: string;
  priceMicroUsdc: string;
  paymasterUrl: string;
  gaslessMode: "sponsored_gasfree" | "erc20_gasless_usdc";
  challengeId: string;
  expiresAt: number;
}

export interface X402PaymentProof {
  challengeId: string;
  nonce: number;
  amountMicroUsdc: string;
  recipient: string;
  targetContract: string;
  entrypoint: string;
  envelope: Snip9OutsideExecutionEnvelope;
}

export interface X402Decision {
  statusCode: 200 | 402 | 403;
  ok: boolean;
  code: string;
  challenge?: X402PaymentChallenge;
  receipt?: AuthorizedSpendReceipt;
  paymasterPreview?: AvnuPaymasterPreview;
  promptScan?: PromptScanResult;
  auditEntry?: AuditChainEntry;
  resourcePayload?: Record<string, unknown>;
}
