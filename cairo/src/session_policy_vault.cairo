use starknet::ContractAddress;

#[derive(Copy, Drop, Serde, starknet::Store, PartialEq)]
pub struct SessionPolicy {
    pub active: bool,
    pub revoked: bool,
    pub max_per_tx: u256,
    pub max_daily_24h: u256,
    pub spent_in_epoch: u256,
    pub current_epoch: u64,
    pub valid_after: u64,
    pub valid_until: u64,
    pub last_nonce: u64,
    pub total_spent: u256,
    pub tx_count: u64,
}

#[starknet::interface]
pub trait ISessionPolicyVault<TContractState> {
    fn register_session(
        ref self: TContractState,
        session_key: felt252,
        max_per_tx: u256,
        max_daily_24h: u256,
        valid_after: u64,
        valid_until: u64,
    );
    fn set_allowed_target_selector(
        ref self: TContractState,
        session_key: felt252,
        target: ContractAddress,
        selector: felt252,
        allowed: bool,
    );
    fn revoke_session(ref self: TContractState, session_key: felt252);
    fn set_frozen(ref self: TContractState, freeze: bool);
    fn set_operator(ref self: TContractState, new_operator: ContractAddress);
    fn authorize_session_spend(
        ref self: TContractState,
        session_key: felt252,
        target: ContractAddress,
        selector: felt252,
        amount: u256,
        nonce: u64,
        outside_nonce: felt252,
        paymaster: ContractAddress,
        intent_hash: felt252,
    ) -> felt252;
    fn preview_authorization(
        self: @TContractState,
        session_key: felt252,
        target: ContractAddress,
        selector: felt252,
        amount: u256,
        nonce: u64,
        outside_nonce: felt252,
    ) -> (bool, felt252);
    fn get_session(self: @TContractState, session_key: felt252) -> SessionPolicy;
    fn is_target_selector_allowed(
        self: @TContractState,
        session_key: felt252,
        target: ContractAddress,
        selector: felt252,
    ) -> bool;
    fn is_outside_nonce_used(
        self: @TContractState, session_key: felt252, outside_nonce: felt252,
    ) -> bool;
    fn get_remaining_daily_allowance(self: @TContractState, session_key: felt252) -> u256;
    fn is_frozen(self: @TContractState) -> bool;
    fn get_owner(self: @TContractState) -> ContractAddress;
    fn get_operator(self: @TContractState) -> ContractAddress;
    fn get_usdc_token(self: @TContractState) -> ContractAddress;
    fn get_receipt_count(self: @TContractState) -> u64;
    fn get_receipt_hash(self: @TContractState, receipt_id: u64) -> felt252;
}

/// Starknet Native Account Abstraction Session-Key Policy Guard (`StarkAgentVault`).
///
/// Designed for SNIP-9 (`execute_from_outside_v2`) + AVNU Paymaster (SNIP-29) gasless
/// x402 autonomous AI agent spending. Enforces:
/// 1. Per-transaction spend cap (`u256`)
/// 2. Rolling 24-hour epoch spend cap (`get_block_timestamp() / 86400`)
/// 3. Strict `(session_key, target_contract, entrypoint_selector)` allowlist
/// 4. Monotonic sequence nonce + SNIP-9 `outside_nonce` replay protection
/// 5. Operator / Owner emergency kill-switch freeze
/// 6. Poseidon-committed audit receipt log & structured `#[event]` telemetry
#[starknet::contract]
pub mod SessionPolicyVault {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_block_timestamp, get_caller_address};
    use super::{ISessionPolicyVault, SessionPolicy};

    pub const EPOCH_SECONDS: u64 = 86400_u64;

    #[storage]
    struct Storage {
        owner: ContractAddress,
        operator: ContractAddress,
        usdc_token: ContractAddress,
        frozen: bool,
        sessions: Map<felt252, SessionPolicy>,
        allowed_calls: Map<felt252, Map<ContractAddress, Map<felt252, bool>>>,
        used_outside_nonces: Map<felt252, Map<felt252, bool>>,
        receipt_count: u64,
        receipt_hashes: Map<u64, felt252>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        SessionRegistered: SessionRegistered,
        TargetSelectorUpdated: TargetSelectorUpdated,
        SessionRevoked: SessionRevoked,
        VaultFreezeToggled: VaultFreezeToggled,
        SessionSpendAuthorized: SessionSpendAuthorized,
    }

    #[derive(Drop, starknet::Event)]
    pub struct SessionRegistered {
        #[key]
        pub session_key: felt252,
        pub max_per_tx: u256,
        pub max_daily_24h: u256,
        pub valid_after: u64,
        pub valid_until: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct TargetSelectorUpdated {
        #[key]
        pub session_key: felt252,
        #[key]
        pub target: ContractAddress,
        #[key]
        pub selector: felt252,
        pub allowed: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct SessionRevoked {
        #[key]
        pub session_key: felt252,
        pub revoked_by: ContractAddress,
        pub timestamp: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct VaultFreezeToggled {
        pub frozen: bool,
        pub triggered_by: ContractAddress,
        pub timestamp: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct SessionSpendAuthorized {
        #[key]
        pub receipt_id: u64,
        #[key]
        pub session_key: felt252,
        #[key]
        pub target: ContractAddress,
        pub selector: felt252,
        pub amount: u256,
        pub nonce: u64,
        pub outside_nonce: felt252,
        pub paymaster: ContractAddress,
        pub epoch: u64,
        pub epoch_spent_after: u256,
        pub intent_hash: felt252,
        pub receipt_hash: felt252,
        pub timestamp: u64,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        operator: ContractAddress,
        usdc_token: ContractAddress,
    ) {
        assert(owner.is_non_zero(), 'OWNER_ZERO');
        assert(operator.is_non_zero(), 'OPERATOR_ZERO');
        assert(usdc_token.is_non_zero(), 'USDC_ZERO');
        self.owner.write(owner);
        self.operator.write(operator);
        self.usdc_token.write(usdc_token);
        self.frozen.write(false);
        self.receipt_count.write(0_u64);
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_owner(self: @ContractState) {
            let caller = get_caller_address();
            assert(caller == self.owner.read(), 'ONLY_OWNER');
        }

        fn assert_owner_or_operator(self: @ContractState) {
            let caller = get_caller_address();
            let is_authorized = caller == self.owner.read() || caller == self.operator.read();
            assert(is_authorized, 'ONLY_OWNER_OR_OPERATOR');
        }

        fn evaluate_policy(
            self: @ContractState,
            session_key: felt252,
            target: ContractAddress,
            selector: felt252,
            amount: u256,
            nonce: u64,
            outside_nonce: felt252,
            now: u64,
        ) -> (bool, felt252, u64, u256) {
            if self.frozen.read() {
                return (false, 'VAULT_FROZEN', 0_u64, 0_u256);
            }

            let policy = self.sessions.entry(session_key).read();
            if !policy.active || policy.revoked {
                return (false, 'SESSION_INACTIVE', 0_u64, 0_u256);
            }

            if now < policy.valid_after {
                return (false, 'SESSION_NOT_STARTED', 0_u64, 0_u256);
            }
            if now > policy.valid_until {
                return (false, 'SESSION_EXPIRED', 0_u64, 0_u256);
            }

            let allowed = self
                .allowed_calls
                .entry(session_key)
                .entry(target)
                .entry(selector)
                .read();
            if !allowed {
                return (false, 'TARGET_SELECTOR_DENIED', 0_u64, 0_u256);
            }

            if amount == 0_u256 {
                return (false, 'AMOUNT_ZERO', 0_u64, 0_u256);
            }
            if amount > policy.max_per_tx {
                return (false, 'EXCEEDS_PER_TX_CAP', 0_u64, 0_u256);
            }

            let expected_nonce = policy.last_nonce + 1_u64;
            if nonce != expected_nonce {
                return (false, 'NONCE_MISMATCH', 0_u64, 0_u256);
            }

            if outside_nonce == 0 {
                return (false, 'OUTSIDE_NONCE_ZERO', 0_u64, 0_u256);
            }
            let outside_used = self
                .used_outside_nonces
                .entry(session_key)
                .entry(outside_nonce)
                .read();
            if outside_used {
                return (false, 'OUTSIDE_NONCE_REPLAY', 0_u64, 0_u256);
            }

            let epoch = now / EPOCH_SECONDS;
            let effective_epoch_spent = if epoch > policy.current_epoch {
                0_u256
            } else {
                policy.spent_in_epoch
            };
            let new_epoch_spent = effective_epoch_spent + amount;
            if new_epoch_spent > policy.max_daily_24h {
                return (false, 'EXCEEDS_24H_CAP', epoch, effective_epoch_spent);
            }

            (true, 'OK', epoch, new_epoch_spent)
        }
    }

    #[abi(embed_v0)]
    impl SessionPolicyVaultImpl of ISessionPolicyVault<ContractState> {
        fn register_session(
            ref self: ContractState,
            session_key: felt252,
            max_per_tx: u256,
            max_daily_24h: u256,
            valid_after: u64,
            valid_until: u64,
        ) {
            self.assert_only_owner();
            assert(session_key != 0, 'SESSION_KEY_ZERO');
            assert(max_per_tx > 0_u256, 'PER_TX_CAP_ZERO');
            assert(max_daily_24h >= max_per_tx, 'DAILY_LT_PER_TX');
            assert(valid_until > valid_after, 'INVALID_WINDOW');

            let now = get_block_timestamp();
            let initial_epoch = now / EPOCH_SECONDS;

            let policy = SessionPolicy {
                active: true,
                revoked: false,
                max_per_tx,
                max_daily_24h,
                spent_in_epoch: 0_u256,
                current_epoch: initial_epoch,
                valid_after,
                valid_until,
                last_nonce: 0_u64,
                total_spent: 0_u256,
                tx_count: 0_u64,
            };
            self.sessions.entry(session_key).write(policy);

            self
                .emit(
                    SessionRegistered {
                        session_key, max_per_tx, max_daily_24h, valid_after, valid_until,
                    },
                );
        }

        fn set_allowed_target_selector(
            ref self: ContractState,
            session_key: felt252,
            target: ContractAddress,
            selector: felt252,
            allowed: bool,
        ) {
            self.assert_only_owner();
            assert(session_key != 0, 'SESSION_KEY_ZERO');
            assert(target.is_non_zero(), 'TARGET_ZERO');
            assert(selector != 0, 'SELECTOR_ZERO');

            self.allowed_calls.entry(session_key).entry(target).entry(selector).write(allowed);
            self.emit(TargetSelectorUpdated { session_key, target, selector, allowed });
        }

        fn revoke_session(ref self: ContractState, session_key: felt252) {
            self.assert_owner_or_operator();
            let mut policy = self.sessions.entry(session_key).read();
            assert(policy.active, 'SESSION_NOT_FOUND');
            policy.active = false;
            policy.revoked = true;
            self.sessions.entry(session_key).write(policy);

            self
                .emit(
                    SessionRevoked {
                        session_key,
                        revoked_by: get_caller_address(),
                        timestamp: get_block_timestamp(),
                    },
                );
        }

        fn set_frozen(ref self: ContractState, freeze: bool) {
            self.assert_owner_or_operator();
            self.frozen.write(freeze);
            self
                .emit(
                    VaultFreezeToggled {
                        frozen: freeze,
                        triggered_by: get_caller_address(),
                        timestamp: get_block_timestamp(),
                    },
                );
        }

        fn set_operator(ref self: ContractState, new_operator: ContractAddress) {
            self.assert_only_owner();
            assert(new_operator.is_non_zero(), 'OPERATOR_ZERO');
            self.operator.write(new_operator);
        }

        fn authorize_session_spend(
            ref self: ContractState,
            session_key: felt252,
            target: ContractAddress,
            selector: felt252,
            amount: u256,
            nonce: u64,
            outside_nonce: felt252,
            paymaster: ContractAddress,
            intent_hash: felt252,
        ) -> felt252 {
            // Only the bound Smart Account (owner) or approved relayer/operator invokes policy commit
            self.assert_owner_or_operator();
            let now = get_block_timestamp();
            let (ok, reason, epoch, new_epoch_spent) = self
                .evaluate_policy(
                    session_key, target, selector, amount, nonce, outside_nonce, now,
                );
            assert(ok, reason);

            let mut policy = self.sessions.entry(session_key).read();
            policy.current_epoch = epoch;
            policy.spent_in_epoch = new_epoch_spent;
            policy.last_nonce = nonce;
            policy.total_spent += amount;
            policy.tx_count += 1_u64;
            self.sessions.entry(session_key).write(policy);

            self.used_outside_nonces.entry(session_key).entry(outside_nonce).write(true);

            let receipt_id = self.receipt_count.read() + 1_u64;
            self.receipt_count.write(receipt_id);

            let target_felt: felt252 = target.into();
            let paymaster_felt: felt252 = paymaster.into();
            let receipt_hash = poseidon_hash_span(
                array![
                    receipt_id.into(),
                    session_key,
                    target_felt,
                    selector,
                    amount.low.into(),
                    amount.high.into(),
                    nonce.into(),
                    outside_nonce,
                    paymaster_felt,
                    now.into(),
                    intent_hash,
                ]
                    .span(),
            );
            self.receipt_hashes.entry(receipt_id).write(receipt_hash);

            self
                .emit(
                    SessionSpendAuthorized {
                        receipt_id,
                        session_key,
                        target,
                        selector,
                        amount,
                        nonce,
                        outside_nonce,
                        paymaster,
                        epoch,
                        epoch_spent_after: new_epoch_spent,
                        intent_hash,
                        receipt_hash,
                        timestamp: now,
                    },
                );

            receipt_hash
        }

        fn preview_authorization(
            self: @ContractState,
            session_key: felt252,
            target: ContractAddress,
            selector: felt252,
            amount: u256,
            nonce: u64,
            outside_nonce: felt252,
        ) -> (bool, felt252) {
            let now = get_block_timestamp();
            let (ok, reason, _, _) = self
                .evaluate_policy(
                    session_key, target, selector, amount, nonce, outside_nonce, now,
                );
            (ok, reason)
        }

        fn get_session(self: @ContractState, session_key: felt252) -> SessionPolicy {
            self.sessions.entry(session_key).read()
        }

        fn is_target_selector_allowed(
            self: @ContractState,
            session_key: felt252,
            target: ContractAddress,
            selector: felt252,
        ) -> bool {
            self.allowed_calls.entry(session_key).entry(target).entry(selector).read()
        }

        fn is_outside_nonce_used(
            self: @ContractState, session_key: felt252, outside_nonce: felt252,
        ) -> bool {
            self.used_outside_nonces.entry(session_key).entry(outside_nonce).read()
        }

        fn get_remaining_daily_allowance(self: @ContractState, session_key: felt252) -> u256 {
            let policy = self.sessions.entry(session_key).read();
            if !policy.active || policy.revoked {
                return 0_u256;
            }
            let now = get_block_timestamp();
            let epoch = now / EPOCH_SECONDS;
            if epoch > policy.current_epoch {
                policy.max_daily_24h
            } else if policy.spent_in_epoch >= policy.max_daily_24h {
                0_u256
            } else {
                policy.max_daily_24h - policy.spent_in_epoch
            }
        }

        fn is_frozen(self: @ContractState) -> bool {
            self.frozen.read()
        }

        fn get_owner(self: @ContractState) -> ContractAddress {
            self.owner.read()
        }

        fn get_operator(self: @ContractState) -> ContractAddress {
            self.operator.read()
        }

        fn get_usdc_token(self: @ContractState) -> ContractAddress {
            self.usdc_token.read()
        }

        fn get_receipt_count(self: @ContractState) -> u64 {
            self.receipt_count.read()
        }

        fn get_receipt_hash(self: @ContractState, receipt_id: u64) -> felt252 {
            self.receipt_hashes.entry(receipt_id).read()
        }
    }

    #[cfg(test)]
    mod tests {
        use starknet::testing::{set_block_timestamp, set_caller_address};
        use starknet::{ContractAddress, contract_address_const};
        use super::{EPOCH_SECONDS, ISessionPolicyVault, SessionPolicyVault};

        const SESSION_KEY: felt252 = 0x123456789abcdef;
        const TRANSFER_SELECTOR: felt252 =
            0x83afd3f4caedc6eebf44246fe54e38c95e3179a5ec9ea81740eca5b482d12e;
        const UPGRADE_SELECTOR: felt252 =
            0x00f2f7c15cbe06c8d94597cd91fd7f3369eae842359235712def5584f8d270cd;

        fn setup_vault() -> (
            SessionPolicyVault::ContractState, ContractAddress, ContractAddress, ContractAddress,
        ) {
            let owner = contract_address_const::<0x101>();
            let operator = contract_address_const::<0x202>();
            let usdc = contract_address_const::<0x303>();

            let mut state = SessionPolicyVault::contract_state_for_testing();
            set_block_timestamp(1_760_000_000_u64);
            set_caller_address(owner);
            SessionPolicyVault::constructor(ref state, owner, operator, usdc);

            // 50 USDC per tx, 100 USDC rolling 24h cap (6 decimals)
            state
                .register_session(
                    SESSION_KEY,
                    50_000_000_u256,
                    100_000_000_u256,
                    1_760_000_000_u64,
                    1_770_000_000_u64,
                );
            state.set_allowed_target_selector(SESSION_KEY, usdc, TRANSFER_SELECTOR, true);
            (state, owner, operator, usdc)
        }

        #[test]
        fn test_authorized_spend_and_24h_epoch_rollover() {
            let (mut state, _, _, usdc) = setup_vault();
            let paymaster = contract_address_const::<0x404>();

            // Spend 1: 45 USDC
            let r1 = state
                .authorize_session_spend(
                    SESSION_KEY,
                    usdc,
                    TRANSFER_SELECTOR,
                    45_000_000_u256,
                    1_u64,
                    0xaaa1,
                    paymaster,
                    0xbeef1,
                );
            assert(r1 != 0, 'RECEIPT_1_ZERO');
            assert(state.get_remaining_daily_allowance(SESSION_KEY) == 55_000_000_u256, 'REM_1');

            // Spend 2: 45 USDC (total 90 <= 100)
            let r2 = state
                .authorize_session_spend(
                    SESSION_KEY,
                    usdc,
                    TRANSFER_SELECTOR,
                    45_000_000_u256,
                    2_u64,
                    0xaaa2,
                    paymaster,
                    0xbeef2,
                );
            assert(r2 != r1, 'RECEIPTS_DISTINCT');
            assert(state.get_remaining_daily_allowance(SESSION_KEY) == 10_000_000_u256, 'REM_2');

            // Spend 3 in same epoch: 20 USDC would exceed 100 USDC 24h cap
            let (ok_same_day, reason_same_day) = state
                .preview_authorization(
                    SESSION_KEY, usdc, TRANSFER_SELECTOR, 20_000_000_u256, 3_u64, 0xaaa3,
                );
            assert(!ok_same_day, 'SHOULD_BLOCK_24H');
            assert(reason_same_day == 'EXCEEDS_24H_CAP', 'REASON_24H');

            // Advance timestamp by +86400s -> epoch rolls over -> allowance resets to 100 USDC
            set_block_timestamp(1_760_000_000_u64 + EPOCH_SECONDS);
            assert(state.get_remaining_daily_allowance(SESSION_KEY) == 100_000_000_u256, 'RESET');

            let r3 = state
                .authorize_session_spend(
                    SESSION_KEY,
                    usdc,
                    TRANSFER_SELECTOR,
                    20_000_000_u256,
                    3_u64,
                    0xaaa3,
                    paymaster,
                    0xbeef3,
                );
            assert(r3 != 0, 'RECEIPT_3_ZERO');
            assert(state.get_receipt_count() == 3_u64, 'COUNT_3');
        }

        #[test]
        fn test_blocks_selector_spoofing_replay_and_freeze() {
            let (mut state, _, operator, usdc) = setup_vault();

            // Disallowed selector (`upgrade`) must fail
            let (ok_sel, reason_sel) = state
                .preview_authorization(
                    SESSION_KEY, usdc, UPGRADE_SELECTOR, 1_000_000_u256, 1_u64, 0xbb01,
                );
            assert(!ok_sel, 'SELECTOR_MUST_FAIL');
            assert(reason_sel == 'TARGET_SELECTOR_DENIED', 'REASON_SELECTOR');

            // Exceeding per-tx cap must fail
            let (ok_cap, reason_cap) = state
                .preview_authorization(
                    SESSION_KEY, usdc, TRANSFER_SELECTOR, 50_000_001_u256, 1_u64, 0xbb02,
                );
            assert(!ok_cap, 'CAP_MUST_FAIL');
            assert(reason_cap == 'EXCEEDS_PER_TX_CAP', 'REASON_CAP');

            // Operator activates emergency freeze
            set_caller_address(operator);
            state.set_frozen(true);
            let (ok_frz, reason_frz) = state
                .preview_authorization(
                    SESSION_KEY, usdc, TRANSFER_SELECTOR, 1_000_000_u256, 1_u64, 0xbb03,
                );
            assert(!ok_frz, 'FREEZE_MUST_BLOCK');
            assert(reason_frz == 'VAULT_FROZEN', 'REASON_FROZEN');
        }

        #[test]
        #[should_panic(expected: ('NONCE_MISMATCH',))]
        fn test_replay_nonce_panics() {
            let (mut state, _, _, usdc) = setup_vault();
            let paymaster = contract_address_const::<0x404>();
            state
                .authorize_session_spend(
                    SESSION_KEY,
                    usdc,
                    TRANSFER_SELECTOR,
                    5_000_000_u256,
                    1_u64,
                    0xcc01,
                    paymaster,
                    0xdd01,
                );
            // Replay nonce 1 -> must panic with NONCE_MISMATCH
            state
                .authorize_session_spend(
                    SESSION_KEY,
                    usdc,
                    TRANSFER_SELECTOR,
                    5_000_000_u256,
                    1_u64,
                    0xcc02,
                    paymaster,
                    0xdd02,
                );
        }
    }
}
