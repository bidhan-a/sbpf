use {
    crate::{config::ExecutionCost, runtime::LogCollector, syscalls::read_vm_slices},
    blake3::Hasher as Blake3Hasher,
    k256::ecdsa::{RecoveryId, Signature, VerifyingKey},
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
    },
    sha2::{Sha256, Sha512},
    sha3::Keccak256,
    solana_big_mod_exp::{BIG_MOD_EXP_MAX_BYTES, BigModExpParams, big_mod_exp},
    solana_poseidon::{self as poseidon, Endianness, Parameters},
};

const SECP256K1_RECOVER_INVALID_RECOVERY_ID: u64 = 2;
const SECP256K1_RECOVER_INVALID_SIGNATURE: u64 = 3;

trait Hasher {
    type Output: AsRef<[u8]>;
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> Self::Output;
}

impl Hasher for Sha256 {
    type Output = [u8; 32];
    fn new() -> Self {
        sha2::Digest::new()
    }
    fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(self, data);
    }
    fn finalize(self) -> Self::Output {
        sha2::Digest::finalize(self).into()
    }
}

impl Hasher for Sha512 {
    type Output = [u8; 64];
    fn new() -> Self {
        sha2::Digest::new()
    }
    fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(self, data);
    }
    fn finalize(self) -> Self::Output {
        sha2::Digest::finalize(self).into()
    }
}

impl Hasher for Keccak256 {
    type Output = [u8; 32];
    fn new() -> Self {
        sha3::Digest::new()
    }
    fn update(&mut self, data: &[u8]) {
        sha3::Digest::update(self, data);
    }
    fn finalize(self) -> Self::Output {
        sha3::Digest::finalize(self).into()
    }
}

impl Hasher for Blake3Hasher {
    type Output = [u8; 32];
    fn new() -> Self {
        blake3::Hasher::new()
    }
    fn update(&mut self, data: &[u8]) {
        blake3::Hasher::update(self, data);
    }
    fn finalize(self) -> Self::Output {
        *blake3::Hasher::finalize(&self).as_bytes()
    }
}

fn hash_slices<H: Hasher>(
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    vals_addr: u64,
    vals_len: u64,
    result_addr: u64,
) -> SbpfVmResult<u64> {
    if vals_len > costs.sha256_max_slices {
        return Err(SbpfVmError::TooManySlices);
    }

    compute.consume(costs.sha256_base_cost)?;
    memory.check_writable(result_addr, size_of::<H::Output>())?;

    let mut hasher = H::new();
    if vals_len > 0 {
        for (ptr, len) in read_vm_slices(memory, vals_addr, vals_len)? {
            let len_usize = isize::try_from(len).map_err(|_| SbpfVmError::InvalidLength)?;
            let bytes = memory.read_bytes(ptr, len_usize as usize)?;
            let cost = costs
                .mem_op_base_cost
                .max(costs.sha256_byte_cost.saturating_mul(len / 2));
            compute.consume(cost)?;
            hasher.update(bytes);
        }
    }

    memory.write_bytes(result_addr, hasher.finalize().as_ref())?;
    Ok(0)
}

pub fn sol_sha256(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    hash_slices::<Sha256>(
        memory,
        compute,
        costs,
        registers[0],
        registers[1],
        registers[2],
    )
}

pub fn sol_sha512(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    if registers[1] > costs.sha256_max_slices {
        if let Ok(mut log_collector) = log_collector.try_borrow_mut() {
            log_collector.push(format!(
                "Sha512 Hashing {} sequences in one syscall is over the limit {}",
                registers[1], costs.sha256_max_slices,
            ));
        }
        return Err(SbpfVmError::TooManySlices);
    }

    hash_slices::<Sha512>(
        memory,
        compute,
        costs,
        registers[0],
        registers[1],
        registers[2],
    )
}

pub fn sol_keccak256(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    hash_slices::<Keccak256>(
        memory,
        compute,
        costs,
        registers[0],
        registers[1],
        registers[2],
    )
}

pub fn sol_blake3(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    hash_slices::<Blake3Hasher>(
        memory,
        compute,
        costs,
        registers[0],
        registers[1],
        registers[2],
    )
}

pub fn sol_secp256k1_recover(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let (hash_addr, recovery_id_val, sig_addr, result_addr) =
        (registers[0], registers[1], registers[2], registers[3]);

    compute.consume(costs.secp256k1_recover_cost)?;
    memory.check_writable(result_addr, 64)?;

    let hash = memory.read_bytes(hash_addr, 32)?;
    let signature_bytes = memory.read_bytes(sig_addr, 64)?;

    let Some(recovery_id) = u8::try_from(recovery_id_val)
        .ok()
        .and_then(|id| RecoveryId::try_from(id).ok())
    else {
        return Ok(SECP256K1_RECOVER_INVALID_RECOVERY_ID);
    };
    let Ok(signature) = Signature::try_from(signature_bytes) else {
        return Ok(SECP256K1_RECOVER_INVALID_SIGNATURE);
    };
    let Ok(public_key) = VerifyingKey::recover_from_prehash(hash, &signature, recovery_id) else {
        return Ok(SECP256K1_RECOVER_INVALID_SIGNATURE);
    };

    let uncompressed = public_key.to_sec1_point(false);
    memory.write_bytes(result_addr, &uncompressed.as_bytes()[1..65])?;
    Ok(0)
}

pub fn sol_big_mod_exp(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    compute.consume(costs.big_modular_exponentiation_base_cost)?;
    let raw = memory.read_bytes(registers[0], size_of::<BigModExpParams>())?;
    if !raw.as_ptr().cast::<BigModExpParams>().is_aligned() {
        return Err(SbpfVmError::UnalignedPointer);
    }
    let word = |i: usize| u64::from_le_bytes(raw[i * 8..(i + 1) * 8].try_into().unwrap());
    let params = BigModExpParams {
        base: word(0),
        base_len: word(1),
        exponent: word(2),
        exponent_len: word(3),
        modulus: word(4),
        modulus_len: word(5),
    };
    if params.base_len > BIG_MOD_EXP_MAX_BYTES
        || params.exponent_len > BIG_MOD_EXP_MAX_BYTES
        || params.modulus_len > BIG_MOD_EXP_MAX_BYTES
    {
        return Err(SbpfVmError::InvalidLength);
    }

    let exponent = memory.read_bytes(params.exponent, params.exponent_len as usize)?;
    let Some(cost) =
        costs.big_mod_exp_operation_cost(params.base_len, params.modulus_len, exponent)
    else {
        compute.consume(u64::MAX)?;
        return Err(SbpfVmError::ComputeBudgetExceeded {
            limit: compute.borrow().limit,
            consumed: u64::MAX,
        });
    };
    compute.consume(cost)?;
    let base = memory.read_bytes(params.base, params.base_len as usize)?;
    let modulus = memory.read_bytes(params.modulus, params.modulus_len as usize)?;
    let value = big_mod_exp(base, exponent, modulus).ok_or(SbpfVmError::InvalidAttribute)?;
    memory.write_bytes(registers[1], &value)?;
    Ok(0)
}

pub fn sol_poseidon(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    let parameters =
        Parameters::try_from(registers[0]).map_err(|_| SbpfVmError::InvalidPoseidonParameters)?;
    let endianness =
        Endianness::try_from(registers[1]).map_err(|_| SbpfVmError::InvalidPoseidonEndianness)?;
    let (vals_addr, vals_len, result_addr) = (registers[2], registers[3], registers[4]);
    if vals_len > 12 {
        if let Ok(mut logs) = log_collector.try_borrow_mut() {
            logs.push(format!(
                "Poseidon hashing {} sequences is not supported",
                vals_len,
            ));
        }
        return Err(SbpfVmError::InvalidLength);
    }
    let Some(cost) = costs.poseidon_cost(vals_len) else {
        if let Ok(mut logs) = log_collector.try_borrow_mut() {
            logs.push("Overflow while calculating the compute cost".to_string());
        }
        return Err(SbpfVmError::ArithmeticOverflow);
    };
    compute.consume(cost)?;
    memory.check_writable(result_addr, poseidon::HASH_BYTES)?;
    let inputs = read_vm_slices(memory, vals_addr, vals_len)?
        .into_iter()
        .map(|(ptr, len)| {
            let len = isize::try_from(len).map_err(|_| SbpfVmError::InvalidLength)?;
            memory.read_bytes(ptr, len as usize)
        })
        .collect::<SbpfVmResult<Vec<_>>>()?;
    let Ok(hash) = poseidon::hashv(parameters, endianness, &inputs) else {
        return Ok(1);
    };
    memory.write_bytes(result_addr, &hash.to_bytes())?;
    Ok(0)
}

#[cfg(test)]
#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::syscalls::tests::test_helpers::{costs, make_memory, meter},
        sbpf_vm::{errors::SbpfVmError, memory::Memory},
    };

    fn write_slices(memory: &mut Memory, addr: u64, slices: &[(u64, u64)]) {
        for (i, (ptr, len)) in slices.iter().enumerate() {
            memory.write_u64(addr + i as u64 * 16, *ptr).unwrap();
            memory.write_u64(addr + i as u64 * 16 + 8, *len).unwrap();
        }
    }

    #[test]
    fn hashes_cover_every_variant_and_error_path() {
        type HashCall = fn([u64; 5], &mut Memory, &ComputeMeter) -> SbpfVmResult<u64>;
        let calls: [HashCall; 4] = [
            |r, m, c| sol_sha256(r, m, c, &costs()),
            |r, m, c| sol_sha512(r, m, c, &costs(), &LogCollector::default()),
            |r, m, c| sol_keccak256(r, m, c, &costs()),
            |r, m, c| sol_blake3(r, m, c, &costs()),
        ];
        let result_addr = Memory::HEAP_START + 128;
        for call in calls {
            // Success with one slice.
            let mut memory = make_memory();
            memory.write_bytes(Memory::HEAP_START, b"hello").unwrap();
            write_slices(
                &mut memory,
                Memory::HEAP_START + 64,
                &[(Memory::HEAP_START, 5)],
            );
            assert_eq!(
                call(
                    [Memory::HEAP_START + 64, 1, result_addr, 0, 0],
                    &mut memory,
                    &meter(1_000_000)
                )
                .unwrap(),
                0
            );
            // An empty input list skips the slice loop entirely.
            let mut memory = make_memory();
            assert_eq!(
                call([0, 0, result_addr, 0, 0], &mut memory, &meter(1_000_000)).unwrap(),
                0
            );
            // More slices than the limit reject before any charge.
            let mut memory = make_memory();
            assert!(matches!(
                call([0, 20_001, result_addr, 0, 0], &mut memory, &meter(1)),
                Err(SbpfVmError::TooManySlices)
            ));
            // A slice length above isize::MAX rejects translation.
            let mut memory = make_memory();
            write_slices(
                &mut memory,
                Memory::HEAP_START,
                &[(Memory::HEAP_START, u64::MAX)],
            );
            assert!(matches!(
                call(
                    [Memory::HEAP_START, 1, result_addr, 0, 0],
                    &mut memory,
                    &meter(u64::MAX)
                ),
                Err(SbpfVmError::InvalidLength)
            ));
        }
        // The sha512 guard logs its diagnostic before rejecting.
        let logs = LogCollector::default();
        let mut memory = make_memory();
        assert!(matches!(
            sol_sha512(
                [0, 20_001, result_addr, 0, 0],
                &mut memory,
                &meter(1),
                &costs(),
                &logs
            ),
            Err(SbpfVmError::TooManySlices)
        ));
        assert_eq!(
            *logs.borrow(),
            ["Sha512 Hashing 20001 sequences in one syscall is over the limit 20000"]
        );
        // An already-borrowed collector silently skips the diagnostic push.
        let logs = LogCollector::default();
        let _guard = logs.borrow();
        let mut memory = make_memory();
        assert!(matches!(
            sol_sha512(
                [0, 20_001, result_addr, 0, 0],
                &mut memory,
                &meter(1),
                &costs(),
                &logs
            ),
            Err(SbpfVmError::TooManySlices)
        ));
    }

    #[test]
    fn secp256k1_recover_covers_success_and_all_error_returns() {
        // Published-style vector: small r, high s; all four recovery ids succeed.
        const HASH: [u8; 32] = [
            0xce, 0x1a, 0x06, 0x90, 0x25, 0x3f, 0xd3, 0xc0, 0xc4, 0x24, 0x5b, 0x97, 0x32, 0x08,
            0x97, 0x51, 0x9d, 0xbf, 0x88, 0x27, 0x50, 0xd7, 0x71, 0x74, 0x7e, 0x39, 0x47, 0xf4,
            0x26, 0xf0, 0xf6, 0x68,
        ];
        const SIGNATURE: [u8; 64] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x91, 0x8b, 0x27, 0x2d, 0xdb, 0xa4, 0x1b, 0x04, 0xe2, 0x77, 0x06, 0x34,
            0x65, 0x3b, 0x7e, 0x33, 0xf4, 0x87, 0x5a, 0x0c, 0x5a, 0x25, 0xd4, 0x86, 0xc7, 0x58,
            0x41, 0xf5, 0xb1, 0xb2, 0x33, 0x77, 0xd9, 0xee, 0x6c, 0x23, 0xea, 0xe6, 0x6f, 0xf4,
            0xc2, 0x2b, 0x02, 0x58, 0x9d, 0x33, 0xa6, 0xc0,
        ];
        let mut memory = make_memory();
        let hash_addr = Memory::HEAP_START;
        let sig_addr = Memory::HEAP_START + 64;
        let result_addr = Memory::HEAP_START + 192;
        memory.write_bytes(hash_addr, &HASH).unwrap();
        memory.write_bytes(sig_addr, &SIGNATURE).unwrap();
        assert_eq!(
            sol_secp256k1_recover(
                [hash_addr, 0, sig_addr, result_addr, 0],
                &mut memory,
                &meter(1_000_000),
                &costs()
            )
            .unwrap(),
            0
        );
        // Recovery ids outside 0..4 reject before signature parsing.
        assert_eq!(
            sol_secp256k1_recover(
                [hash_addr, 4, sig_addr, result_addr, 0],
                &mut memory,
                &meter(1_000_000),
                &costs()
            )
            .unwrap(),
            2
        );
        // A malformed signature (r = 0) rejects after parsing the recovery id.
        let mut bad_sig = SIGNATURE;
        bad_sig[..32].copy_from_slice(&[0; 32]);
        memory.write_bytes(sig_addr, &bad_sig).unwrap();
        assert_eq!(
            sol_secp256k1_recover(
                [hash_addr, 0, sig_addr, result_addr, 0],
                &mut memory,
                &meter(1_000_000),
                &costs()
            )
            .unwrap(),
            3
        );
        // A canonical signature whose recovery exceeds the field rejects too:
        // r = n - 1 with id 2 needs x = r + n, past p.
        let mut unrecoverable = SIGNATURE;
        unrecoverable[..32].copy_from_slice(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x40,
        ]);
        unrecoverable[63] = 1;
        memory.write_bytes(sig_addr, &unrecoverable).unwrap();
        assert_eq!(
            sol_secp256k1_recover(
                [hash_addr, 2, sig_addr, result_addr, 0],
                &mut memory,
                &meter(1_000_000),
                &costs()
            )
            .unwrap(),
            3
        );
    }

    mod big_mod_exp_tests {
        use super::*;

        const PARAMS: u64 = Memory::HEAP_START;
        const BASE: u64 = PARAMS + 256;
        const EXPONENT: u64 = PARAMS + 1_024;
        const MODULUS: u64 = PARAMS + 2_048;
        const OUTPUT: u64 = PARAMS + 4_096;

        fn fixture(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Memory {
            let mut memory = make_memory();
            for (i, (addr, data)) in [(BASE, base), (EXPONENT, exponent), (MODULUS, modulus)]
                .into_iter()
                .enumerate()
            {
                memory.write_bytes(addr, data).unwrap();
                memory
                    .write_u64(
                        PARAMS + i as u64 * 16,
                        if data.is_empty() { u64::MAX } else { addr },
                    )
                    .unwrap();
                memory
                    .write_u64(PARAMS + i as u64 * 16 + 8, data.len() as u64)
                    .unwrap();
            }
            memory
        }

        #[test]
        fn big_mod_exp_covers_success_and_every_error_path() {
            let mut memory = fixture(&[5], &[2], &[7]);
            assert_eq!(
                sol_big_mod_exp(
                    [PARAMS, OUTPUT, 0, 0, 0],
                    &mut memory,
                    &meter(579),
                    &costs()
                )
                .unwrap(),
                0
            );
            let mut memory = fixture(&[5], &[2], &[7]);
            assert!(matches!(
                sol_big_mod_exp(
                    [PARAMS + 1, OUTPUT, 0, 0, 0],
                    &mut memory,
                    &meter(50),
                    &costs()
                ),
                Err(SbpfVmError::UnalignedPointer)
            ));
            let mut memory = fixture(&[5], &[2], &[7]);
            memory.write_u64(PARAMS + 8, 513).unwrap();
            assert!(matches!(
                sol_big_mod_exp([PARAMS, OUTPUT, 0, 0, 0], &mut memory, &meter(50), &costs()),
                Err(SbpfVmError::InvalidLength)
            ));
            let invalid_costs = ExecutionCost {
                big_modular_exponentiation_cost_divisor: 0,
                ..costs()
            };
            let mut memory = fixture(&[5], &[2], &[7]);
            memory.write_u64(PARAMS, u64::MAX).unwrap();
            assert!(matches!(
                sol_big_mod_exp(
                    [PARAMS, OUTPUT, 0, 0, 0],
                    &mut memory,
                    &meter(u64::MAX),
                    &invalid_costs
                ),
                Err(SbpfVmError::ComputeBudgetExceeded { .. })
            ));
            let mut memory = fixture(&[5], &[2], &[1]);
            assert!(matches!(
                sol_big_mod_exp(
                    [PARAMS, OUTPUT, 0, 0, 0],
                    &mut memory,
                    &meter(579),
                    &costs()
                ),
                Err(SbpfVmError::InvalidAttribute)
            ));
        }
    }

    mod poseidon_tests {
        use super::*;

        const DESCRIPTORS: u64 = Memory::HEAP_START;
        const INPUT: u64 = DESCRIPTORS + 256;
        const OUTPUT: u64 = DESCRIPTORS + 1_024;

        fn fixture(inputs: &[&[u8]]) -> Memory {
            let mut memory = make_memory();
            for (i, bytes) in inputs.iter().enumerate() {
                let ptr = INPUT + i as u64 * 40;
                memory.write_bytes(ptr, bytes).unwrap();
                write_slices(
                    &mut memory,
                    DESCRIPTORS + i as u64 * 16,
                    &[(ptr, bytes.len() as u64)],
                );
            }
            memory
        }

        #[test]
        fn poseidon_covers_success_and_every_error_path() {
            let mut memory = fixture(&[&[1; 32], &[2; 32]]);
            assert_eq!(
                sol_poseidon(
                    [0, 0, DESCRIPTORS, 2, OUTPUT],
                    &mut memory,
                    &meter(1_000),
                    &costs(),
                    &LogCollector::default()
                )
                .unwrap(),
                0
            );
            let mut memory = fixture(&[]);
            assert!(matches!(
                sol_poseidon(
                    [1, 0, DESCRIPTORS, 1, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &costs(),
                    &LogCollector::default()
                ),
                Err(SbpfVmError::InvalidPoseidonParameters)
            ));
            let mut memory = fixture(&[]);
            assert!(matches!(
                sol_poseidon(
                    [0, 2, DESCRIPTORS, 1, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &costs(),
                    &LogCollector::default()
                ),
                Err(SbpfVmError::InvalidPoseidonEndianness)
            ));
            let logs = LogCollector::default();
            let mut memory = fixture(&[]);
            assert!(matches!(
                sol_poseidon(
                    [0, 0, u64::MAX, 13, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &costs(),
                    &logs
                ),
                Err(SbpfVmError::InvalidLength)
            ));
            assert_eq!(
                *logs.borrow(),
                ["Poseidon hashing 13 sequences is not supported"]
            );
            let mut custom_costs = costs();
            custom_costs.poseidon_cost_coefficient_a = u64::MAX;
            let logs = LogCollector::default();
            let mut memory = fixture(&[]);
            assert!(matches!(
                sol_poseidon(
                    [0, 0, u64::MAX, 2, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &custom_costs,
                    &logs
                ),
                Err(SbpfVmError::ArithmeticOverflow)
            ));
            assert_eq!(
                *logs.borrow(),
                ["Overflow while calculating the compute cost"]
            );
            let mut memory = fixture(&[]);
            assert_eq!(
                sol_poseidon(
                    [0, 0, u64::MAX, 0, OUTPUT],
                    &mut memory,
                    &meter(600),
                    &costs(),
                    &LogCollector::default()
                )
                .unwrap(),
                1
            );
            // An already-borrowed collector silently skips both diagnostics.
            let logs = LogCollector::default();
            let _guard = logs.borrow();
            let mut memory = fixture(&[]);
            assert!(matches!(
                sol_poseidon(
                    [0, 0, u64::MAX, 13, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &costs(),
                    &logs
                ),
                Err(SbpfVmError::InvalidLength)
            ));
            let mut custom_costs = costs();
            custom_costs.poseidon_cost_coefficient_a = u64::MAX;
            let mut memory = fixture(&[]);
            assert!(matches!(
                sol_poseidon(
                    [0, 0, u64::MAX, 2, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &custom_costs,
                    &logs
                ),
                Err(SbpfVmError::ArithmeticOverflow)
            ));
            // A bad inner slice descriptor propagates through collection.
            let mut memory = make_memory();
            write_slices(&mut memory, DESCRIPTORS, &[(u64::MAX, 32)]);
            assert!(matches!(
                sol_poseidon(
                    [0, 0, DESCRIPTORS, 1, OUTPUT],
                    &mut memory,
                    &meter(1_000),
                    &costs(),
                    &LogCollector::default()
                ),
                Err(SbpfVmError::MemoryOutOfBounds(u64::MAX, 0))
            ));
        }
    }
}
