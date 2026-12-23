use crate::syscalls_map::{SyscallMap, compute_syscall_entries_const};

pub const REGISTERED_SYSCALLS: &[&str] = &[
    "abort",
    "sol_panic_",
    "sol_log_",
    "sol_log_64_",
    "sol_log_compute_units_",
    "sol_log_pubkey",
    "sol_create_program_address",
    "sol_try_find_program_address",
    "sol_sha256",
    "sol_keccak256",
    "sol_secp256k1_recover",
    "sol_blake3",
    "sol_curve_validate_point",
    "sol_curve_group_op",
    "sol_get_clock_sysvar",
    "sol_get_epoch_schedule_sysvar",
    "sol_get_fees_sysvar",
    "sol_get_rent_sysvar",
    "sol_get_last_restart_slot",
    "sol_memcpy_",
    "sol_memmove_",
    "sol_memcmp_",
    "sol_memset_",
    "sol_invoke_signed_c",
    "sol_invoke_signed_rust",
    "sol_invoke_signed_v2",
    "sol_alloc_free_",
    "sol_set_return_data",
    "sol_get_return_data",
    "sol_log_data",
    "sol_get_processed_sibling_instruction",
    "sol_get_stack_height",
    "sol_sha512",
    "sol_curve_multiscalar_mul",
    "sol_curve_decompress",
    "sol_curve_pairing_map",
    "sol_get_epoch_rewards_sysvar",
    "sol_alt_bn128_group_op",
    "sol_big_mod_exp",
    "sol_poseidon",
    "sol_remaining_compute_units",
    "sol_alt_bn128_compression",
    "sol_get_sysvar",
    "sol_get_epoch_stake",
];

pub static SYSCALLS: SyscallMap<'static> =
    SyscallMap::from_entries(&compute_syscall_entries_const::<
        { REGISTERED_SYSCALLS.len() },
    >(REGISTERED_SYSCALLS));

#[cfg(test)]
mod tests {
    use {super::*, std::collections::HashSet, syscall_map::murmur3_32};

    #[test]
    fn registry_has_unique_names_and_hashes() {
        let mut names = HashSet::new();
        let mut hashes = HashSet::new();
        assert_eq!(SYSCALLS.len(), REGISTERED_SYSCALLS.len());
        for &name in REGISTERED_SYSCALLS {
            assert!(names.insert(name), "duplicate name: {name}");
            let hash = murmur3_32(name);
            assert!(hashes.insert(hash), "duplicate hash: {name}, {hash:#x}");
            assert_eq!(SYSCALLS.get(hash), Some(name), "{name}");
        }
    }
}
