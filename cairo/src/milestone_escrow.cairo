use starknet::ContractAddress;

#[derive(Copy, Drop, Serde, starknet::Store, PartialEq)]
pub struct EscrowDeal {
    pub payer: ContractAddress,
    pub payee: ContractAddress,
    pub token: ContractAddress,
    pub total_funded: u256,
    pub total_released: u256,
    pub milestone_count: u8,
    pub review_window_secs: u64,
    pub disputed: bool,
    pub finalized: bool,
}

#[derive(Copy, Drop, Serde, starknet::Store, PartialEq)]
pub struct MilestoneTranche {
    pub bps: u16,
    pub allocated_amount: u256,
    pub expected_deliverable_hash: felt252,
    pub submitted_deliverable_hash: felt252,
    pub submitted_at: u64,
    pub released: bool,
}

#[starknet::interface]
pub trait IMilestoneEscrow<TContractState> {
    fn create_escrow(
        ref self: TContractState,
        payee: ContractAddress,
        token: ContractAddress,
        total_funded: u256,
        review_window_secs: u64,
        bps_splits: Span<u16>,
        expected_hashes: Span<felt252>,
    ) -> u64;
    fn submit_deliverable(
        ref self: TContractState,
        escrow_id: u64,
        milestone_index: u8,
        sha256_high: u128,
        sha256_low: u128,
    ) -> felt252;
    fn approve_and_release(
        ref self: TContractState, escrow_id: u64, milestone_index: u8,
    ) -> u256;
    fn claim_timeout_release(
        ref self: TContractState, escrow_id: u64, milestone_index: u8,
    ) -> u256;
    fn raise_dispute(ref self: TContractState, escrow_id: u64);
    fn resolve_dispute(ref self: TContractState, escrow_id: u64, release_to_payee: bool);
    fn compute_deliverable_commitment(
        self: @TContractState, sha256_high: u128, sha256_low: u128,
    ) -> felt252;
    fn verify_conservation(self: @TContractState, escrow_id: u64) -> (u256, u256, u256, bool);
    fn get_deal(self: @TContractState, escrow_id: u64) -> EscrowDeal;
    fn get_milestone(
        self: @TContractState, escrow_id: u64, milestone_index: u8,
    ) -> MilestoneTranche;
    fn get_arbiter(self: @TContractState) -> ContractAddress;
    fn get_escrow_count(self: @TContractState) -> u64;
}

/// Cairo 2 Deliverable-Hash Milestone Escrow with Exact `u256` Zero-Dust Conservation
/// and Anti-Ghosting Timeout Release.
///
/// Key invariants:
/// 1. Exact `u256` conservation: sum(milestone_i.allocated_amount) == total_funded (0 dust).
///    The terminal milestone absorbs any integer division remainder.
/// 2. Dual SHA-256 -> Poseidon commitment: off-chain 256-bit SHA-256 artifact digests are
///    passed as `(sha256_high: u128, sha256_low: u128)` and compressed via Starknet Poseidon.
/// 3. Anti-ghosting protection: after `review_window_secs` elapses with no dispute, the
///    autonomous agent (payee) can permissionlessly claim the milestone release.
#[starknet::contract]
pub mod MilestoneEscrow {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_block_timestamp, get_caller_address};
    use super::{EscrowDeal, IMilestoneEscrow, MilestoneTranche};

    pub const BPS_DENOMINATOR: u32 = 10000_u32;
    pub const BPS_DENOMINATOR_U256: u256 = 10000_u256;
    pub const MAX_MILESTONES: u32 = 10_u32;

    #[storage]
    struct Storage {
        arbiter: ContractAddress,
        escrow_count: u64,
        deals: Map<u64, EscrowDeal>,
        milestones: Map<u64, Map<u8, MilestoneTranche>>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        EscrowCreated: EscrowCreated,
        DeliverableSubmitted: DeliverableSubmitted,
        MilestoneReleased: MilestoneReleased,
        DisputeRaised: DisputeRaised,
        DisputeResolved: DisputeResolved,
    }

    #[derive(Drop, starknet::Event)]
    pub struct EscrowCreated {
        #[key]
        pub escrow_id: u64,
        #[key]
        pub payer: ContractAddress,
        #[key]
        pub payee: ContractAddress,
        pub token: ContractAddress,
        pub total_funded: u256,
        pub milestone_count: u8,
        pub review_window_secs: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct DeliverableSubmitted {
        #[key]
        pub escrow_id: u64,
        #[key]
        pub milestone_index: u8,
        pub deliverable_hash: felt252,
        pub submitted_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct MilestoneReleased {
        #[key]
        pub escrow_id: u64,
        #[key]
        pub milestone_index: u8,
        pub payee: ContractAddress,
        pub amount: u256,
        pub via_timeout: bool,
        pub timestamp: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct DisputeRaised {
        #[key]
        pub escrow_id: u64,
        pub raised_by: ContractAddress,
        pub timestamp: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct DisputeResolved {
        #[key]
        pub escrow_id: u64,
        pub release_to_payee: bool,
        pub settled_amount: u256,
        pub timestamp: u64,
    }

    #[constructor]
    fn constructor(ref self: ContractState, arbiter: ContractAddress) {
        assert(arbiter.is_non_zero(), 'ARBITER_ZERO');
        self.arbiter.write(arbiter);
        self.escrow_count.write(0_u64);
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn poseidon_from_sha256_parts(sha256_high: u128, sha256_low: u128) -> felt252 {
            poseidon_hash_span(array![sha256_high.into(), sha256_low.into()].span())
        }

        fn execute_release(
            ref self: ContractState, escrow_id: u64, milestone_index: u8, via_timeout: bool,
        ) -> u256 {
            let mut deal = self.deals.entry(escrow_id).read();
            assert(deal.total_funded > 0_u256, 'ESCROW_NOT_FOUND');
            assert(!deal.disputed, 'ESCROW_DISPUTED');
            assert(!deal.finalized, 'ESCROW_FINALIZED');
            assert(milestone_index < deal.milestone_count, 'INDEX_OUT_OF_RANGE');

            let mut tranche = self.milestones.entry(escrow_id).entry(milestone_index).read();
            assert(tranche.submitted_at > 0_u64, 'DELIVERABLE_NOT_SUBMITTED');
            assert(!tranche.released, 'ALREADY_RELEASED');

            tranche.released = true;
            self.milestones.entry(escrow_id).entry(milestone_index).write(tranche);

            deal.total_released += tranche.allocated_amount;
            if deal.total_released == deal.total_funded {
                deal.finalized = true;
            }
            self.deals.entry(escrow_id).write(deal);

            self
                .emit(
                    MilestoneReleased {
                        escrow_id,
                        milestone_index,
                        payee: deal.payee,
                        amount: tranche.allocated_amount,
                        via_timeout,
                        timestamp: get_block_timestamp(),
                    },
                );

            tranche.allocated_amount
        }
    }

    #[abi(embed_v0)]
    impl MilestoneEscrowImpl of IMilestoneEscrow<ContractState> {
        fn create_escrow(
            ref self: ContractState,
            payee: ContractAddress,
            token: ContractAddress,
            total_funded: u256,
            review_window_secs: u64,
            bps_splits: Span<u16>,
            expected_hashes: Span<felt252>,
        ) -> u64 {
            let payer = get_caller_address();
            assert(payer.is_non_zero(), 'PAYER_ZERO');
            assert(payee.is_non_zero(), 'PAYEE_ZERO');
            assert(token.is_non_zero(), 'TOKEN_ZERO');
            assert(total_funded > 0_u256, 'AMOUNT_ZERO');
            assert(review_window_secs >= 60_u64, 'WINDOW_TOO_SHORT');

            let count = bps_splits.len();
            assert(count >= 1_u32 && count <= MAX_MILESTONES, 'INVALID_MILESTONE_COUNT');
            assert(expected_hashes.len() == count, 'HASH_LEN_MISMATCH');

            let mut bps_sum: u32 = 0_u32;
            let mut i: u32 = 0_u32;
            while i < count {
                let b: u16 = *bps_splits.at(i);
                assert(b > 0_u16, 'BPS_ZERO');
                bps_sum += b.into();
                i += 1_u32;
            }
            assert(bps_sum == BPS_DENOMINATOR, 'BPS_SUM_NOT_10000');

            let escrow_id = self.escrow_count.read() + 1_u64;
            self.escrow_count.write(escrow_id);

            let milestone_count_u8: u8 = count.try_into().unwrap();
            let deal = EscrowDeal {
                payer,
                payee,
                token,
                total_funded,
                total_released: 0_u256,
                milestone_count: milestone_count_u8,
                review_window_secs,
                disputed: false,
                finalized: false,
            };
            self.deals.entry(escrow_id).write(deal);

            // Exact u256 integer conservation: terminal milestone absorbs integer division dust
            let mut allocated_so_far: u256 = 0_u256;
            let mut idx: u32 = 0_u32;
            while idx < count {
                let bps: u16 = *bps_splits.at(idx);
                let expected_hash: felt252 = *expected_hashes.at(idx);
                let allocated_amount = if idx + 1_u32 == count {
                    total_funded - allocated_so_far
                } else {
                    let part = (total_funded * bps.into()) / BPS_DENOMINATOR_U256;
                    allocated_so_far += part;
                    part
                };

                let idx_u8: u8 = idx.try_into().unwrap();
                self
                    .milestones
                    .entry(escrow_id)
                    .entry(idx_u8)
                    .write(
                        MilestoneTranche {
                            bps,
                            allocated_amount,
                            expected_deliverable_hash: expected_hash,
                            submitted_deliverable_hash: 0,
                            submitted_at: 0_u64,
                            released: false,
                        },
                    );
                idx += 1_u32;
            }

            self
                .emit(
                    EscrowCreated {
                        escrow_id,
                        payer,
                        payee,
                        token,
                        total_funded,
                        milestone_count: milestone_count_u8,
                        review_window_secs,
                    },
                );

            escrow_id
        }

        fn submit_deliverable(
            ref self: ContractState,
            escrow_id: u64,
            milestone_index: u8,
            sha256_high: u128,
            sha256_low: u128,
        ) -> felt252 {
            let deal = self.deals.entry(escrow_id).read();
            assert(deal.total_funded > 0_u256, 'ESCROW_NOT_FOUND');
            assert(get_caller_address() == deal.payee, 'ONLY_PAYEE');
            assert(!deal.disputed, 'ESCROW_DISPUTED');
            assert(milestone_index < deal.milestone_count, 'INDEX_OUT_OF_RANGE');

            let mut tranche = self.milestones.entry(escrow_id).entry(milestone_index).read();
            assert(!tranche.released, 'ALREADY_RELEASED');

            let commitment = InternalImpl::poseidon_from_sha256_parts(sha256_high, sha256_low);
            if tranche.expected_deliverable_hash != 0 {
                assert(commitment == tranche.expected_deliverable_hash, 'DELIVERABLE_HASH_MISMATCH');
            }

            let now = get_block_timestamp();
            tranche.submitted_deliverable_hash = commitment;
            tranche.submitted_at = now;
            self.milestones.entry(escrow_id).entry(milestone_index).write(tranche);

            self
                .emit(
                    DeliverableSubmitted {
                        escrow_id,
                        milestone_index,
                        deliverable_hash: commitment,
                        submitted_at: now,
                    },
                );

            commitment
        }

        fn approve_and_release(
            ref self: ContractState, escrow_id: u64, milestone_index: u8,
        ) -> u256 {
            let deal = self.deals.entry(escrow_id).read();
            assert(get_caller_address() == deal.payer, 'ONLY_PAYER');
            self.execute_release(escrow_id, milestone_index, false)
        }

        fn claim_timeout_release(
            ref self: ContractState, escrow_id: u64, milestone_index: u8,
        ) -> u256 {
            let deal = self.deals.entry(escrow_id).read();
            assert(get_caller_address() == deal.payee, 'ONLY_PAYEE');
            assert(!deal.disputed, 'ESCROW_DISPUTED');
            assert(milestone_index < deal.milestone_count, 'INDEX_OUT_OF_RANGE');

            let tranche = self.milestones.entry(escrow_id).entry(milestone_index).read();
            assert(tranche.submitted_at > 0_u64, 'DELIVERABLE_NOT_SUBMITTED');

            let unlock_at = tranche.submitted_at + deal.review_window_secs;
            assert(get_block_timestamp() >= unlock_at, 'REVIEW_WINDOW_ACTIVE');

            self.execute_release(escrow_id, milestone_index, true)
        }

        fn raise_dispute(ref self: ContractState, escrow_id: u64) {
            let mut deal = self.deals.entry(escrow_id).read();
            assert(deal.total_funded > 0_u256, 'ESCROW_NOT_FOUND');
            assert(!deal.finalized, 'ESCROW_FINALIZED');

            let caller = get_caller_address();
            assert(caller == deal.payer || caller == deal.payee, 'ONLY_PARTY');
            deal.disputed = true;
            self.deals.entry(escrow_id).write(deal);

            self
                .emit(
                    DisputeRaised {
                        escrow_id, raised_by: caller, timestamp: get_block_timestamp(),
                    },
                );
        }

        fn resolve_dispute(ref self: ContractState, escrow_id: u64, release_to_payee: bool) {
            assert(get_caller_address() == self.arbiter.read(), 'ONLY_ARBITER');
            let mut deal = self.deals.entry(escrow_id).read();
            assert(deal.disputed, 'NOT_DISPUTED');
            assert(!deal.finalized, 'ESCROW_FINALIZED');

            let remaining = deal.total_funded - deal.total_released;
            if release_to_payee {
                deal.total_released = deal.total_funded;
            }
            deal.disputed = false;
            deal.finalized = true;
            self.deals.entry(escrow_id).write(deal);

            self
                .emit(
                    DisputeResolved {
                        escrow_id,
                        release_to_payee,
                        settled_amount: remaining,
                        timestamp: get_block_timestamp(),
                    },
                );
        }

        fn compute_deliverable_commitment(
            self: @ContractState, sha256_high: u128, sha256_low: u128,
        ) -> felt252 {
            InternalImpl::poseidon_from_sha256_parts(sha256_high, sha256_low)
        }

        fn verify_conservation(self: @ContractState, escrow_id: u64) -> (u256, u256, u256, bool) {
            let deal = self.deals.entry(escrow_id).read();
            let mut sum_allocated: u256 = 0_u256;
            let mut i: u8 = 0_u8;
            while i < deal.milestone_count {
                let tranche = self.milestones.entry(escrow_id).entry(i).read();
                sum_allocated += tranche.allocated_amount;
                i += 1_u8;
            }
            let remaining = deal.total_funded - deal.total_released;
            let conserved = (sum_allocated == deal.total_funded)
                && (deal.total_released + remaining == deal.total_funded);
            (deal.total_funded, deal.total_released, remaining, conserved)
        }

        fn get_deal(self: @ContractState, escrow_id: u64) -> EscrowDeal {
            self.deals.entry(escrow_id).read()
        }

        fn get_milestone(
            self: @ContractState, escrow_id: u64, milestone_index: u8,
        ) -> MilestoneTranche {
            self.milestones.entry(escrow_id).entry(milestone_index).read()
        }

        fn get_arbiter(self: @ContractState) -> ContractAddress {
            self.arbiter.read()
        }

        fn get_escrow_count(self: @ContractState) -> u64 {
            self.escrow_count.read()
        }
    }

    #[cfg(test)]
    mod tests {
        use starknet::contract_address_const;
        use starknet::testing::{set_block_timestamp, set_caller_address};
        use super::{IMilestoneEscrow, MilestoneEscrow};

        #[test]
        fn test_zero_dust_conservation_and_anti_ghosting_timeout() {
            let arbiter = contract_address_const::<0x901>();
            let payer = contract_address_const::<0x111>();
            let payee = contract_address_const::<0x222>();
            let usdc = contract_address_const::<0x333>();

            let mut state = MilestoneEscrow::contract_state_for_testing();
            set_block_timestamp(1_760_000_000_u64);
            MilestoneEscrow::constructor(ref state, arbiter);

            // Prime/odd amount: 100_001 micro-USDC split 3333 / 3333 / 3334 bps
            let sha_hi: u128 = 0x11223344556677889900aabbccddeeff_u128;
            let sha_lo: u128 = 0xffeeddccbbaa00998877665544332211_u128;
            let expected_m0 = state.compute_deliverable_commitment(sha_hi, sha_lo);

            set_caller_address(payer);
            let escrow_id = state
                .create_escrow(
                    payee,
                    usdc,
                    100_001_u256,
                    3600_u64,
                    array![3333_u16, 3333_u16, 3334_u16].span(),
                    array![expected_m0, 0, 0].span(),
                );

            let m0 = state.get_milestone(escrow_id, 0_u8);
            let m1 = state.get_milestone(escrow_id, 1_u8);
            let m2 = state.get_milestone(escrow_id, 2_u8);
            // 33330 + 33330 + 33341 = 100_001 (0 dust!)
            assert(m0.allocated_amount == 33_330_u256, 'M0_AMT');
            assert(m1.allocated_amount == 33_330_u256, 'M1_AMT');
            assert(m2.allocated_amount == 33_341_u256, 'M2_ABSORBS_DUST');

            let (funded, released, remaining, conserved) = state.verify_conservation(escrow_id);
            assert(funded == 100_001_u256 && released == 0_u256 && remaining == 100_001_u256, 'INIT');
            assert(conserved, 'ZERO_DUST_CONSERVED');

            // Payee submits deliverable matching SHA-256 -> Poseidon commitment
            set_caller_address(payee);
            let committed = state.submit_deliverable(escrow_id, 0_u8, sha_hi, sha_lo);
            assert(committed == expected_m0, 'COMMITMENT_MATCH');

            // Payer ghosts -> after 3600s review window, payee claims timeout release
            set_block_timestamp(1_760_003_600_u64);
            let paid = state.claim_timeout_release(escrow_id, 0_u8);
            assert(paid == 33_330_u256, 'TIMEOUT_PAID');

            let (_, released_after, rem_after, conserved_after) = state
                .verify_conservation(escrow_id);
            assert(released_after == 33_330_u256, 'REL_AFTER');
            assert(rem_after == 66_671_u256, 'REM_AFTER');
            assert(conserved_after, 'CONSERVED_AFTER');
        }

        #[test]
        #[should_panic(expected: ('REVIEW_WINDOW_ACTIVE',))]
        fn test_early_timeout_claim_rejected() {
            let arbiter = contract_address_const::<0x901>();
            let payer = contract_address_const::<0x111>();
            let payee = contract_address_const::<0x222>();
            let usdc = contract_address_const::<0x333>();

            let mut state = MilestoneEscrow::contract_state_for_testing();
            set_block_timestamp(1_760_000_000_u64);
            MilestoneEscrow::constructor(ref state, arbiter);

            set_caller_address(payer);
            let escrow_id = state
                .create_escrow(
                    payee,
                    usdc,
                    50_000_000_u256,
                    3600_u64,
                    array![10000_u16].span(),
                    array![0].span(),
                );

            set_caller_address(payee);
            state.submit_deliverable(escrow_id, 0_u8, 1_u128, 2_u128);
            // Only 100s passed (< 3600s) -> must panic
            set_block_timestamp(1_760_000_100_u64);
            state.claim_timeout_release(escrow_id, 0_u8);
        }
    }
}
