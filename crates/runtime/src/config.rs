use {
    solana_address::Address, solana_clock::Clock, solana_epoch_rewards::EpochRewards,
    solana_epoch_schedule::EpochSchedule, solana_last_restart_slot::LastRestartSlot,
    solana_rent::Rent, solana_slot_hashes::SlotHashes, solana_stake_history::StakeHistory,
    std::collections::HashMap,
};

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub compute_budget: u64,
    pub max_call_depth: usize,
    pub heap_size: usize,
    pub max_cpi_depth: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            compute_budget: 200_000,
            max_call_depth: 64,
            heap_size: 32 * 1024,
            max_cpi_depth: 4,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct EpochStakeContext {
    pub total_active_stake: u64,
    pub vote_account_stakes: HashMap<Address, u64>,
}

#[derive(Debug, Default)]
pub struct SysvarContext {
    pub clock: Clock,
    pub rent: Rent,
    pub epoch_schedule: EpochSchedule,
    pub last_restart_slot: LastRestartSlot,
    pub epoch_rewards: EpochRewards,
    pub slot_hashes: SlotHashes,
    pub stake_history: StakeHistory,
    pub epoch_stake: EpochStakeContext,
}

impl Clone for SysvarContext {
    fn clone(&self) -> Self {
        Self {
            clock: self.clock.clone(),
            rent: self.rent.clone(),
            epoch_schedule: self.epoch_schedule.clone(),
            last_restart_slot: self.last_restart_slot.clone(),
            epoch_rewards: self.epoch_rewards.clone(),
            slot_hashes: SlotHashes::new(self.slot_hashes.slot_hashes()),
            stake_history: self.stake_history.clone(),
            epoch_stake: self.epoch_stake.clone(),
        }
    }
}

/// Reference: https://github.com/anza-xyz/agave/blob/master/program-runtime/src/execution_budget.rs
#[derive(Debug, Clone)]
pub struct ExecutionCost {
    pub syscall_base_cost: u64,
    pub log_64_units: u64,
    pub log_pubkey_units: u64,
    pub create_program_address_units: u64,
    pub invoke_units: u64,
    pub max_cpi_instruction_size: u64,
    pub cpi_bytes_per_unit: u64,
    pub max_instruction_stack_depth: usize,
    pub max_instruction_trace_length: usize,
    pub sha256_base_cost: u64,
    pub sha256_byte_cost: u64,
    pub sha256_max_slices: u64,
    pub sysvar_base_cost: u64,
    pub secp256k1_recover_cost: u64,
    pub curve25519_edwards_validate_point_cost: u64,
    pub curve25519_edwards_add_cost: u64,
    pub curve25519_edwards_subtract_cost: u64,
    pub curve25519_edwards_multiply_cost: u64,
    pub curve25519_edwards_msm_base_cost: u64,
    pub curve25519_edwards_msm_incremental_cost: u64,
    pub curve25519_ristretto_validate_point_cost: u64,
    pub curve25519_ristretto_add_cost: u64,
    pub curve25519_ristretto_subtract_cost: u64,
    pub curve25519_ristretto_multiply_cost: u64,
    pub curve25519_ristretto_msm_base_cost: u64,
    pub curve25519_ristretto_msm_incremental_cost: u64,
    pub bls12_381_g1_add_cost: u64,
    pub bls12_381_g2_add_cost: u64,
    pub bls12_381_g1_subtract_cost: u64,
    pub bls12_381_g2_subtract_cost: u64,
    pub bls12_381_g1_multiply_cost: u64,
    pub bls12_381_g2_multiply_cost: u64,
    pub bls12_381_g1_decompress_cost: u64,
    pub bls12_381_g2_decompress_cost: u64,
    pub bls12_381_g1_validate_cost: u64,
    pub bls12_381_g2_validate_cost: u64,
    pub bls12_381_one_pair_cost: u64,
    pub bls12_381_additional_pair_cost: u64,
    pub secp256r1_add_cost: u64,
    pub secp256r1_subtract_cost: u64,
    pub secp256r1_multiply_cost: u64,
    pub secp256r1_msm_base_cost: u64,
    pub secp256r1_msm_incremental_cost: u64,
    pub secp256r1_validate_cost: u64,
    pub secp256r1_decompress_cost: u64,
    pub heap_size: u64,
    pub heap_cost: u64,
    pub mem_op_base_cost: u64,
    pub alt_bn128_addition_cost: u64,
    pub alt_bn128_multiplication_cost: u64,
    pub alt_bn128_g2_addition_cost: u64,
    pub alt_bn128_g2_multiplication_cost: u64,
    pub alt_bn128_pairing_one_pair_cost_first: u64,
    pub alt_bn128_pairing_one_pair_cost_other: u64,
    pub alt_bn128_g1_compress: u64,
    pub alt_bn128_g1_decompress: u64,
    pub alt_bn128_g2_compress: u64,
    pub alt_bn128_g2_decompress: u64,
    pub big_modular_exponentiation_base_cost: u64,
    pub big_modular_exponentiation_cost_divisor: u64,
    pub poseidon_cost_coefficient_a: u64,
    pub poseidon_cost_coefficient_c: u64,
    pub get_remaining_compute_units_cost: u64,
}

impl Default for ExecutionCost {
    fn default() -> Self {
        Self {
            syscall_base_cost: 100,
            log_64_units: 100,
            log_pubkey_units: 100,
            create_program_address_units: 1500,
            invoke_units: 946,
            max_cpi_instruction_size: 46 * 1024,
            cpi_bytes_per_unit: 250,
            max_instruction_stack_depth: 9,
            max_instruction_trace_length: 64,
            sha256_base_cost: 85,
            sha256_byte_cost: 1,
            sha256_max_slices: 20_000,
            sysvar_base_cost: 100,
            secp256k1_recover_cost: 25_000,
            curve25519_edwards_validate_point_cost: 159,
            curve25519_edwards_add_cost: 473,
            curve25519_edwards_subtract_cost: 475,
            curve25519_edwards_multiply_cost: 2_177,
            curve25519_edwards_msm_base_cost: 2_273,
            curve25519_edwards_msm_incremental_cost: 758,
            curve25519_ristretto_validate_point_cost: 169,
            curve25519_ristretto_add_cost: 521,
            curve25519_ristretto_subtract_cost: 519,
            curve25519_ristretto_multiply_cost: 2_208,
            curve25519_ristretto_msm_base_cost: 2_303,
            curve25519_ristretto_msm_incremental_cost: 788,
            bls12_381_g1_add_cost: 128,
            bls12_381_g2_add_cost: 203,
            bls12_381_g1_subtract_cost: 129,
            bls12_381_g2_subtract_cost: 204,
            bls12_381_g1_multiply_cost: 4_627,
            bls12_381_g2_multiply_cost: 8_255,
            bls12_381_g1_decompress_cost: 2_100,
            bls12_381_g2_decompress_cost: 3_050,
            bls12_381_g1_validate_cost: 1_565,
            bls12_381_g2_validate_cost: 1_968,
            bls12_381_one_pair_cost: 25_445,
            bls12_381_additional_pair_cost: 13_023,
            secp256r1_add_cost: 520,
            secp256r1_subtract_cost: 520,
            secp256r1_multiply_cost: 9_000,
            secp256r1_msm_base_cost: 9_000,
            secp256r1_msm_incremental_cost: 3_800,
            secp256r1_validate_cost: 20,
            secp256r1_decompress_cost: 610,
            heap_size: 32 * 1024,
            heap_cost: 8,
            mem_op_base_cost: 10,
            alt_bn128_addition_cost: 334,
            alt_bn128_multiplication_cost: 3_840,
            alt_bn128_g2_addition_cost: 535,
            alt_bn128_g2_multiplication_cost: 15_670,
            alt_bn128_pairing_one_pair_cost_first: 36_364,
            alt_bn128_pairing_one_pair_cost_other: 12_121,
            alt_bn128_g1_compress: 30,
            alt_bn128_g1_decompress: 398,
            alt_bn128_g2_compress: 86,
            alt_bn128_g2_decompress: 13_610,
            big_modular_exponentiation_base_cost: 50,
            big_modular_exponentiation_cost_divisor: 4,
            poseidon_cost_coefficient_a: 61,
            poseidon_cost_coefficient_c: 542,
            get_remaining_compute_units_cost: 100,
        }
    }
}

impl ExecutionCost {
    pub fn poseidon_cost(&self, inputs: u64) -> Option<u64> {
        self.poseidon_cost_coefficient_a
            .checked_mul(inputs.checked_pow(2)?)?
            .checked_add(self.poseidon_cost_coefficient_c)
    }

    pub fn big_mod_exp_operation_cost(
        &self,
        base_len: u64,
        modulus_len: u64,
        exponent: &[u8],
    ) -> Option<u64> {
        let words = u128::from(base_len.max(modulus_len).div_ceil(8));
        let mult_complexity = words.checked_mul(words)?.checked_add(22)?;
        let (complexity, divisor) = if matches!(
            exponent.split_first(),
            Some((1, rest)) if rest.iter().all(|byte| *byte == 0)
        ) {
            (mult_complexity, 15)
        } else {
            let exponent_words = big_mod_exp_adjusted_exponent_length(exponent)
                .checked_div(64)?
                .checked_add(1)?;
            let multiplications = 80u64.checked_mul(exponent_words)?.checked_add(12)?;
            (
                mult_complexity.checked_mul(u128::from(multiplications))?,
                self.big_modular_exponentiation_cost_divisor,
            )
        };
        let divisor = u128::from(divisor);
        let cost = complexity
            .checked_add(divisor.checked_sub(1)?)?
            .checked_div(divisor)?;
        u64::try_from(cost).ok()
    }
}

fn big_mod_exp_highest_set_bit_index_le(bytes: &[u8]) -> Option<u64> {
    bytes.iter().enumerate().rev().find_map(|(index, byte)| {
        (*byte != 0).then(|| {
            (index as u64)
                .saturating_mul(u64::from(u8::BITS))
                .saturating_add(u64::from(7_u32.saturating_sub(byte.leading_zeros())))
        })
    })
}

fn big_mod_exp_adjusted_exponent_length(exponent: &[u8]) -> u64 {
    if exponent.len() <= 32 {
        big_mod_exp_highest_set_bit_index_le(exponent).unwrap_or(0)
    } else {
        let (trailing_bytes, most_significant_32_bytes) =
            exponent.split_at(exponent.len().saturating_sub(32));
        (trailing_bytes.len() as u64)
            .saturating_mul(u64::from(u8::BITS))
            .saturating_add(
                big_mod_exp_highest_set_bit_index_le(most_significant_32_bytes).unwrap_or(0),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poseidon_cost_overflow_paths_return_none() {
        let costs = ExecutionCost::default();
        assert_eq!(costs.poseidon_cost(1), Some(603));
        assert_eq!(costs.poseidon_cost(1 << 32), None);
        assert_eq!(
            ExecutionCost {
                poseidon_cost_coefficient_a: u64::MAX,
                ..costs.clone()
            }
            .poseidon_cost(2),
            None
        );
        assert_eq!(
            ExecutionCost {
                poseidon_cost_coefficient_c: u64::MAX,
                ..costs
            }
            .poseidon_cost(1),
            None
        );
    }

    #[test]
    fn big_mod_exp_pricing_covers_special_cases_and_checked_limits() {
        let costs = ExecutionCost::default();
        // Exponent = 1 prices with divisor 15 regardless of its length.
        for len in [1, 2, 32, 33, 512] {
            let mut one = vec![0; len];
            one[0] = 1;
            assert_eq!(costs.big_mod_exp_operation_cost(512, 1, &one), Some(275));
        }
        // Word rounding on the base/modulus lengths.
        for (base_len, modulus_len, expected) in [(0, 0, 506), (9, 1, 598), (17, 8, 713)] {
            assert_eq!(
                costs.big_mod_exp_operation_cost(base_len, modulus_len, &[2]),
                Some(expected)
            );
        }
        // The adjusted exponent length walks bytes little-endian and only
        // examines the most significant 32 bytes.
        for (bytes, highest, adjusted) in [
            (vec![], None, 0),
            (vec![0; 32], None, 0),
            (vec![1], Some(0), 0),
            (vec![0x80, 0, 0], Some(7), 7),
            (vec![0, 1, 0], Some(8), 8),
            (vec![0xff; 33], Some(263), 263),
            (vec![0; 33], None, 8),
        ] {
            assert_eq!(big_mod_exp_highest_set_bit_index_le(&bytes), highest);
            assert_eq!(big_mod_exp_adjusted_exponent_length(&bytes), adjusted);
        }
        assert_eq!(
            costs.big_mod_exp_operation_cost(512, 512, &vec![0xff; 128]),
            Some(1_330_114)
        );
        let zero_divisor = ExecutionCost {
            big_modular_exponentiation_cost_divisor: 0,
            ..costs.clone()
        };
        assert_eq!(zero_divisor.big_mod_exp_operation_cost(8, 8, &[2]), None);
        assert_eq!(zero_divisor.big_mod_exp_operation_cost(8, 8, &[1]), Some(2));
        assert_eq!(costs.big_mod_exp_operation_cost(u64::MAX, 0, &[1]), None);
        assert_eq!(costs.big_mod_exp_operation_cost(0, u64::MAX, &[2]), None);
    }
}
