pub mod abort;
pub mod bn254;
pub mod crypto;
pub mod curve;
pub mod log;
pub mod memory;
pub mod pda;
pub mod return_data;
pub mod sibling;
pub mod sysvar;

use {
    crate::{
        config::{ExecutionCost, SysvarContext},
        cpi::request::{self, CpiRequest},
        runtime::LogCollector,
    },
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
        syscalls::SyscallHandler,
    },
    solana_account::Account,
    solana_address::Address,
    std::{cell::RefCell, collections::HashMap, rc::Rc},
};

const ACCOUNT_META_SIZE: u64 = 34;
const ACCOUNT_INFO_BYTE_SIZE: u64 = 80;

pub(crate) fn read_vm_slices(
    memory: &Memory,
    addr: u64,
    len: u64,
) -> SbpfVmResult<Vec<(u64, u64)>> {
    if len == 0 {
        return Ok(Vec::new());
    }

    let byte_len =
        isize::try_from(len.saturating_mul(16)).map_err(|_| SbpfVmError::InvalidLength)?;
    let raw = memory.read_bytes(addr, byte_len as usize)?;
    if !raw.as_ptr().cast::<u64>().is_aligned() {
        return Err(SbpfVmError::UnalignedPointer);
    }
    Ok(raw
        .as_chunks::<16>()
        .0
        .iter()
        .map(|chunk| {
            let ptr = u64::from_le_bytes(chunk[..8].try_into().unwrap());
            let slice_len = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            (ptr, slice_len)
        })
        .collect())
}

pub struct RuntimeSyscallHandler {
    pub costs: ExecutionCost,
    pub program_id: Address,
    pub sysvars: SysvarContext,
    pub stack_height: u64,
    pub pending_cpi: Option<CpiRequest>,
    pub return_data: crate::cpi::ReturnData,
    pub log_collector: LogCollector,
    pub accounts_metadata: Vec<crate::serialize::SerializedAccountMetadata>,
    pub account_state: HashMap<Address, Account>,
    pub pending_cpi_v2: bool,
    pub instruction_trace: sibling::InstructionTrace,
    pub instruction_index: usize,
}

impl RuntimeSyscallHandler {
    pub fn new(
        costs: ExecutionCost,
        program_id: Address,
        sysvars: SysvarContext,
        log_collector: LogCollector,
    ) -> Self {
        Self {
            costs,
            program_id,
            sysvars,
            stack_height: 1,
            pending_cpi: None,
            return_data: None,
            log_collector,
            accounts_metadata: Vec::new(),
            account_state: HashMap::new(),
            pending_cpi_v2: false,
            instruction_trace: Rc::new(RefCell::new(Vec::new())),
            instruction_index: 0,
        }
    }
}

// Consume CUs for CPI.
fn consume_cpi_compute_units(
    request: &CpiRequest,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<()> {
    // Base invoke cost.
    compute.consume(costs.invoke_units)?;

    // Instruction data and account meta cost.
    let data_cost = request.data.len() as u64 / costs.cpi_bytes_per_unit;
    let meta_cost = (request.accounts.len() as u64 * ACCOUNT_META_SIZE) / costs.cpi_bytes_per_unit;
    compute.consume(data_cost + meta_cost)?;

    // Account info translation cost.
    let account_info_cost =
        (request.caller_accounts.len() as u64 * ACCOUNT_INFO_BYTE_SIZE) / costs.cpi_bytes_per_unit;
    compute.consume(account_info_cost)?;

    // Per-account data cost (skip duplicates).
    let mut seen = Vec::with_capacity(request.accounts.len());
    for meta in request.accounts.iter() {
        if seen.contains(&meta.pubkey) {
            continue;
        }
        seen.push(meta.pubkey);
        if let Some(caller) = request
            .caller_accounts
            .iter()
            .find(|c| c.pubkey == meta.pubkey)
        {
            let acct_cost = caller.data_len / costs.cpi_bytes_per_unit;
            compute.consume(acct_cost)?;
        }
    }
    Ok(())
}

impl SyscallHandler for RuntimeSyscallHandler {
    fn handle(
        &mut self,
        name: &str,
        registers: [u64; 5],
        memory: &mut Memory,
        compute: ComputeMeter,
    ) -> SbpfVmResult<u64> {
        match name {
            "sol_log_" => log::sol_log(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.log_collector,
            ),
            "sol_log_64_" => log::sol_log_64(registers, &compute, &self.costs, &self.log_collector),
            "sol_log_data" => log::sol_log_data(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.log_collector,
            ),
            "sol_log_pubkey" => log::sol_log_pubkey(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.log_collector,
            ),
            "sol_log_compute_units_" => {
                log::sol_log_compute_units(&compute, &self.costs, &self.log_collector)
            }
            "sol_remaining_compute_units" => {
                log::sol_remaining_compute_units(&compute, &self.costs)
            }
            "sol_get_stack_height" => {
                compute.consume(self.costs.syscall_base_cost)?;
                Ok(self.stack_height)
            }
            "sol_get_processed_sibling_instruction" => {
                sibling::sol_get_processed_sibling_instruction(
                    registers,
                    memory,
                    &compute,
                    &self.costs,
                    &self.instruction_trace,
                    self.instruction_index,
                )
            }

            "sol_memcpy_" => memory::sol_memcpy(registers, memory, &compute, &self.costs),
            "sol_memmove_" => memory::sol_memmove(registers, memory, &compute, &self.costs),
            "sol_memset_" => memory::sol_memset(registers, memory, &compute, &self.costs),
            "sol_memcmp_" => memory::sol_memcmp(registers, memory, &compute, &self.costs),
            "sol_alloc_free_" => memory::sol_alloc_free(registers, memory, &compute, &self.costs),

            "abort" => abort::abort(),
            "sol_panic_" => abort::sol_panic(registers, memory),

            "sol_sha256" => crypto::sol_sha256(registers, memory, &compute, &self.costs),
            "sol_keccak256" => crypto::sol_keccak256(registers, memory, &compute, &self.costs),
            "sol_blake3" => crypto::sol_blake3(registers, memory, &compute, &self.costs),
            "sol_sha512" => crypto::sol_sha512(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.log_collector,
            ),
            "sol_secp256k1_recover" => {
                crypto::sol_secp256k1_recover(registers, memory, &compute, &self.costs)
            }
            "sol_big_mod_exp" => crypto::sol_big_mod_exp(registers, memory, &compute, &self.costs),
            "sol_poseidon" => crypto::sol_poseidon(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.log_collector,
            ),
            "sol_alt_bn128_group_op" => {
                bn254::sol_alt_bn128_group_op(registers, memory, &compute, &self.costs)
            }
            "sol_alt_bn128_compression" => {
                bn254::sol_alt_bn128_compression(registers, memory, &compute, &self.costs)
            }
            "sol_curve_validate_point" => {
                curve::sol_curve_validate_point(registers, memory, &compute, &self.costs)
            }
            "sol_curve_group_op" => {
                curve::sol_curve_group_op(registers, memory, &compute, &self.costs)
            }
            "sol_curve_multiscalar_mul" => {
                curve::sol_curve_multiscalar_mul(registers, memory, &compute, &self.costs)
            }
            "sol_curve_decompress" => {
                curve::sol_curve_decompress(registers, memory, &compute, &self.costs)
            }
            "sol_curve_pairing_map" => {
                curve::sol_curve_pairing_map(registers, memory, &compute, &self.costs)
            }

            "sol_create_program_address" => {
                pda::sol_create_program_address(registers, memory, &compute, &self.costs)
            }
            "sol_try_find_program_address" => {
                pda::sol_try_find_program_address(registers, memory, &compute, &self.costs)
            }

            "sol_get_clock_sysvar" => sysvar::sol_get_clock_sysvar(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.sysvars,
            ),
            "sol_get_rent_sysvar" => {
                sysvar::sol_get_rent_sysvar(registers, memory, &compute, &self.costs, &self.sysvars)
            }
            "sol_get_epoch_schedule_sysvar" => sysvar::sol_get_epoch_schedule_sysvar(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.sysvars,
            ),
            "sol_get_last_restart_slot" => sysvar::sol_get_last_restart_slot(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.sysvars,
            ),
            "sol_get_epoch_rewards_sysvar" => sysvar::sol_get_epoch_rewards_sysvar(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.sysvars,
            ),
            "sol_get_epoch_stake" => {
                sysvar::sol_get_epoch_stake(registers, memory, &compute, &self.costs, &self.sysvars)
            }
            "sol_get_sysvar" => {
                sysvar::sol_get_sysvar(registers, memory, &compute, &self.costs, &self.sysvars)
            }

            "sol_set_return_data" => {
                let (result, data) = return_data::sol_set_return_data(
                    registers,
                    memory,
                    &compute,
                    &self.costs,
                    &self.program_id,
                )?;
                self.return_data = data;
                Ok(result)
            }
            "sol_get_return_data" => return_data::sol_get_return_data(
                registers,
                memory,
                &compute,
                &self.costs,
                &self.return_data,
            ),

            "sol_invoke_signed_c" => {
                let request = request::parse_cpi_c(registers, memory, &self.program_id)?;
                consume_cpi_compute_units(&request, &compute, &self.costs)?;
                self.pending_cpi = Some(request);
                Ok(0)
            }
            "sol_invoke_signed_rust" => {
                let request = request::parse_cpi_rust(registers, memory, &self.program_id)?;
                consume_cpi_compute_units(&request, &compute, &self.costs)?;
                self.pending_cpi = Some(request);
                Ok(0)
            }
            "sol_invoke_signed_v2" => {
                let request =
                    crate::cpi::v2::parse_invoke_signed(registers, memory, &compute, self)?;
                self.pending_cpi = Some(request);
                self.pending_cpi_v2 = true;
                Ok(0)
            }

            _ => {
                compute.consume(self.costs.syscall_base_cost)?;
                eprintln!("Unknown syscall: {}", name);
                Ok(0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        self::test_helpers::{make_memory, meter},
        super::*,
        crate::cpi::request::{CallerAccountInfo, CpiAccountMeta},
        sbpf_vm::errors::SbpfVmError,
        std::{cell::RefCell, rc::Rc},
    };

    pub(crate) mod test_helpers {
        use {
            crate::config::ExecutionCost,
            sbpf_vm::{compute::ComputeMeter, memory::Memory},
        };

        pub fn make_memory() -> Memory {
            Memory::new(vec![], vec![], 4096, 64 * 1024)
        }

        pub fn costs() -> ExecutionCost {
            ExecutionCost::default()
        }

        pub fn meter(limit: u64) -> ComputeMeter {
            ComputeMeter::new(limit)
        }
    }

    const LIMIT: u64 = 1_000_000;

    #[test]
    fn read_vm_slices_empty_array_ignores_pointer() {
        let memory = make_memory();
        for addr in [0, 1, Memory::HEAP_START + 1, u64::MAX] {
            assert!(read_vm_slices(&memory, addr, 0).unwrap().is_empty());
        }
    }

    #[test]
    fn read_vm_slices_decodes_le_descriptors_without_translating_inner_slices() {
        let mut memory = make_memory();
        let expected: [(u64, u64); 2] = [
            (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210),
            (u64::MAX, 0),
        ];
        let addr = Memory::HEAP_START;
        for (i, (ptr, len)) in expected.iter().enumerate() {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&ptr.to_le_bytes());
            bytes[8..].copy_from_slice(&len.to_le_bytes());
            memory.write_bytes(addr + i as u64 * 16, &bytes).unwrap();
        }
        assert_eq!(read_vm_slices(&memory, addr, 1).unwrap(), expected[..1]);
        assert_eq!(read_vm_slices(&memory, addr, 2).unwrap(), expected);
    }

    #[test]
    fn read_vm_slices_rejects_host_length_and_saturating_multiplication() {
        let memory = make_memory();
        for len in [(isize::MAX as u64 / 16) + 1, u64::MAX / 16 + 1, u64::MAX] {
            assert!(
                matches!(
                    read_vm_slices(&memory, u64::MAX, len),
                    Err(SbpfVmError::InvalidLength)
                ),
                "len={len}"
            );
        }
        assert!(matches!(
            read_vm_slices(&memory, Memory::HEAP_START, isize::MAX as u64 / 16),
            Err(SbpfVmError::MemoryOutOfBounds(..))
        ));
    }

    #[test]
    fn read_vm_slices_checks_bounds_before_host_alignment() {
        let memory = make_memory();
        assert!(matches!(
            read_vm_slices(&memory, Memory::HEAP_START + 1, 1),
            Err(SbpfVmError::UnalignedPointer)
        ));
        let end = Memory::HEAP_START + memory.heap.len() as u64;
        for addr in [end - 8, end - 7, end, u64::MAX] {
            assert!(
                matches!(
                    read_vm_slices(&memory, addr, 1),
                    Err(SbpfVmError::MemoryOutOfBounds(..))
                ),
                "addr={addr:#x}"
            );
        }
    }

    fn addr(seed: u8) -> Address {
        Address::new_from_array([seed; 32])
    }

    fn meta(pubkey: Address) -> CpiAccountMeta {
        CpiAccountMeta {
            pubkey,
            is_signer: false,
            is_writable: true,
        }
    }

    fn caller(pubkey: Address, data_len: u64) -> CallerAccountInfo {
        CallerAccountInfo {
            pubkey,
            lamports_addr: 0,
            data_addr: 0,
            data_len,
            owner_addr: 0,
            vm_data_len_addr: 0,
            is_writable: true,
        }
    }

    fn handler() -> RuntimeSyscallHandler {
        RuntimeSyscallHandler::new(
            ExecutionCost::default(),
            addr(7),
            SysvarContext::default(),
            Rc::new(RefCell::new(Vec::new())),
        )
    }

    fn hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn dispatch(
        h: &mut RuntimeSyscallHandler,
        memory: &mut Memory,
        name: &str,
        registers: [u64; 5],
        expected: u64,
        charge: u64,
    ) {
        let compute = meter(charge);
        assert_eq!(
            h.handle(name, registers, memory, compute.clone()).unwrap(),
            expected,
            "{name}"
        );
        assert_eq!(compute.get_consumed(), charge, "{name}");
    }

    #[test]
    fn dispatch_phase_one_logging_allocation_height_and_configured_epoch_stake() {
        let mut h = handler();
        let mut memory = make_memory();
        let base = Memory::HEAP_START;
        memory.write_u64(base, base + 256).unwrap();
        memory.write_u64(base + 8, 3).unwrap();
        memory.write_bytes(base + 256, b"abc").unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_log_data",
            [base, 1, u64::MAX, u64::MAX, u64::MAX],
            0,
            203,
        );
        assert_eq!(*h.log_collector.borrow(), ["Program data: YWJj"]);
        assert_eq!(h.stack_height, 1);
        dispatch(
            &mut h,
            &mut memory,
            "sol_get_stack_height",
            [u64::MAX; 5],
            1,
            100,
        );
        h.stack_height = 7;
        dispatch(
            &mut h,
            &mut memory,
            "sol_get_stack_height",
            [u64::MAX; 5],
            7,
            100,
        );
        dispatch(
            &mut h,
            &mut memory,
            "sol_alloc_free_",
            [1, 0, 0, 0, 0],
            base,
            100,
        );
        dispatch(
            &mut h,
            &mut memory,
            "sol_alloc_free_",
            [2, 0, 0, 0, 0],
            base + 8,
            100,
        );
        assert_eq!(memory.heap_ptr, 10);
        dispatch(
            &mut h,
            &mut memory,
            "sol_alloc_free_",
            [2, base, 0, 0, 0],
            0,
            100,
        );
        assert_eq!(memory.heap_ptr, 10);
        h.sysvars.epoch_stake.total_active_stake = 123_456;
        h.sysvars
            .epoch_stake
            .vote_account_stakes
            .insert(addr(1), 987);
        dispatch(
            &mut h,
            &mut memory,
            "sol_get_epoch_stake",
            [0, u64::MAX, 0, 0, 0],
            123_456,
            100,
        );
        for (key, expected) in [(addr(1), 987), (addr(2), 0)] {
            memory.write_bytes(base + 256, key.as_ref()).unwrap();
            dispatch(
                &mut h,
                &mut memory,
                "sol_get_epoch_stake",
                [base + 256, 0, 0, 0, 0],
                expected,
                110,
            );
        }
        assert_eq!(*h.log_collector.borrow(), ["Program data: YWJj"]);
    }

    #[test]
    fn dispatch_sha512_and_secp256k1_recovery_write_exact_nonzero_known_answers() {
        let mut h = handler();
        let mut memory = make_memory();
        let base = Memory::HEAP_START;
        let output = base + 4096;
        memory.write_u64(base, base + 256).unwrap();
        memory.write_u64(base + 8, 3).unwrap();
        memory.write_bytes(base + 256, b"abc").unwrap();
        memory.write_bytes(output, &[0xa5; 65]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_sha512",
            [base, 1, output, u64::MAX, u64::MAX],
            0,
            95,
        );
        // FIPS 180-4 SHA-512("abc").
        assert_eq!(
            memory.read_bytes(output, 64).unwrap(),
            hex(concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            ))
        );
        memory.write_bytes(base + 256, &[42; 32]).unwrap();
        memory
            .write_bytes(
                base + 320,
                &hex(concat!(
                    "192d7e7a302bd4ff27f48d7852621e0d3cb863a6dd67dd44e0314a25a3aa8668",
                    "359e655b172af60bbaffa2245ab524d72c80fa416c9e018fffd5095e6615f7af"
                )),
            )
            .unwrap();
        memory.write_bytes(output, &[0xa5; 64]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_secp256k1_recover",
            [base + 256, 0, base + 320, output, u64::MAX],
            0,
            25_000,
        );
        assert_eq!(
            memory.read_bytes(output, 64).unwrap(),
            hex(concat!(
                "989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f",
                "631f4d05b3ae518776ee08755a7703e64b2ebc32547504de0b55a142d4ecdf80"
            ))
        );
        assert_eq!(memory.read_u8(output + 64).unwrap(), 0xa5);
        assert!(h.log_collector.borrow().is_empty());
    }

    #[test]
    fn dispatch_mod_exp_poseidon_and_bn254_write_distinct_known_answers() {
        let mut h = handler();
        let mut memory = make_memory();
        let base = Memory::HEAP_START;
        let input = base + 256;
        let output = base + 4096;
        // 2^10 mod 17 = 4. One operand word gives ceil((1 + 22)*92/4) + 50 = 579.
        for (i, value) in [input, 1, input + 64, 1, input + 128, 1].iter().enumerate() {
            memory.write_u64(base + i as u64 * 8, *value).unwrap();
        }
        for (addr, value) in [(input, 2), (input + 64, 10), (input + 128, 17)] {
            memory.write_u8(addr, value).unwrap();
        }
        memory.write_bytes(output, &[0xa5; 65]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_big_mod_exp",
            [base, output, u64::MAX, u64::MAX, u64::MAX],
            0,
            579,
        );
        assert_eq!(memory.read_bytes(output, 2).unwrap(), &[4, 0xa5]);
        memory.write_u64(base, input).unwrap();
        memory.write_u64(base + 8, 32).unwrap();
        memory.write_bytes(input, &[0; 32]).unwrap();
        memory.write_u8(input + 31, 1).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_poseidon",
            [0, 0, base, 1, output],
            0,
            603,
        );
        assert_eq!(
            memory.read_bytes(output, 32).unwrap(),
            hex("29176100eaa962bdc1fe6c654d6a3c130e96a4d1168b33848b897dc502820133")
        );
        assert_eq!(memory.read_u8(output + 32).unwrap(), 0xa5);
        // BN254 G1 generator (1,2) + identity = generator, then compress to x=1.
        let mut point = [0; 64];
        point[31] = 1;
        point[63] = 2;
        memory.write_bytes(input, &[0; 128]).unwrap();
        memory.write_bytes(input, &point).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_alt_bn128_group_op",
            [0, input, 128, output, u64::MAX],
            0,
            334,
        );
        assert_eq!(memory.read_bytes(output, 64).unwrap(), &point);
        memory.write_bytes(output, &[0xa5; 64]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_alt_bn128_compression",
            [0, input, 64, output, u64::MAX],
            0,
            130,
        );
        assert_eq!(memory.read_bytes(output, 32).unwrap(), &point[..32]);
        assert_eq!(memory.read_bytes(output + 32, 32).unwrap(), &[0xa5; 32]);
        assert!(h.log_collector.borrow().is_empty());
    }

    #[test]
    fn dispatch_all_five_curve_names_use_expected_abi_outputs_and_charges() {
        use solana_define_syscall::curve_constants::{
            BLS12_381_BE, CURVE25519_EDWARDS, GROUP_OP_ADD, SECP256R1_BE,
        };
        let mut h = handler();
        let mut memory = make_memory();
        let input = Memory::HEAP_START + 256;
        let right = input + 512;
        let output = Memory::HEAP_START + 4096;
        // RFC 8032 basepoint and identity; scalar=1 makes the MSM result nonzero.
        let edwards = hex("5866666666666666666666666666666666666666666666666666666666666666");
        memory.write_bytes(input, &edwards).unwrap();
        memory.write_u8(right, 1).unwrap();
        memory.write_bytes(output, &[0xa5; 577]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_curve_validate_point",
            [CURVE25519_EDWARDS, input, u64::MAX, u64::MAX, u64::MAX],
            0,
            159,
        );
        assert_eq!(memory.read_bytes(output, 32).unwrap(), &[0xa5; 32]);
        dispatch(
            &mut h,
            &mut memory,
            "sol_curve_group_op",
            [CURVE25519_EDWARDS, GROUP_OP_ADD, input, right, output],
            0,
            473,
        );
        assert_eq!(memory.read_bytes(output, 32).unwrap(), edwards);
        memory.write_bytes(output, &[0xa5; 32]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_curve_multiscalar_mul",
            [CURVE25519_EDWARDS, right, input, 1, output],
            0,
            2_273,
        );
        assert_eq!(memory.read_bytes(output, 32).unwrap(), edwards);
        assert_eq!(memory.read_u8(output + 32).unwrap(), 0xa5);
        // SEC 2 P-256 generator: compressed prefix 3 because y is odd.
        let point = hex(concat!(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        ));
        let compressed = [&[3][..], &point[..32]].concat();
        memory.write_bytes(input, &compressed).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_curve_decompress",
            [SECP256R1_BE, input, output, u64::MAX, u64::MAX],
            0,
            610,
        );
        assert_eq!(memory.read_bytes(output, 64).unwrap(), point);
        // A single pair of BLS infinity points gives the full 576-byte GT identity.
        let mut g1 = [0; 96];
        g1[0] = 0x40;
        let mut g2 = [0; 192];
        g2[0] = 0x40;
        memory.write_bytes(input, &g1).unwrap();
        memory.write_bytes(right, &g2).unwrap();
        memory.write_bytes(output, &[0xa5; 576]).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_curve_pairing_map",
            [BLS12_381_BE, 1, input, right, output],
            0,
            25_445,
        );
        let mut identity = [0; 576];
        identity[575] = 1;
        assert_eq!(memory.read_bytes(output, 576).unwrap(), &identity);
        assert_eq!(memory.read_u8(output + 576).unwrap(), 0xa5);
        assert!(h.log_collector.borrow().is_empty());
    }

    #[test]
    fn dispatch_sibling_uses_handler_trace_and_index_and_copies_ordered_effective_metas() {
        use solana_instruction::AccountMeta;
        let mut h = handler();
        let mut memory = make_memory();
        let base = Memory::HEAP_START;
        let previous = addr(10);
        let metas = [
            AccountMeta::new_readonly(addr(1), true),
            AccountMeta::new(addr(1), false),
        ];
        sibling::record_instruction(&h.instruction_trace, None, 1, previous, b"prior", &metas);
        h.instruction_index = sibling::record_instruction(
            &h.instruction_trace,
            None,
            1,
            h.program_id,
            b"current",
            &[],
        );
        memory.write_bytes(base, &[0xa5; 512]).unwrap();
        memory.write_u64(base, 5).unwrap();
        memory.write_u64(base + 8, 2).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_get_processed_sibling_instruction",
            [0, base, base + 64, base + 128, base + 256],
            1,
            100,
        );
        assert_eq!(memory.read_bytes(base + 64, 32).unwrap(), previous.as_ref());
        assert_eq!(memory.read_bytes(base + 128, 5).unwrap(), b"prior");
        for index in 0..2 {
            let record = base + 256 + index * 34;
            assert_eq!(memory.read_bytes(record, 32).unwrap(), addr(1).as_ref());
            assert_eq!(memory.read_bytes(record + 32, 2).unwrap(), &[1, 1]);
        }
        let before = memory.heap.clone();
        dispatch(
            &mut h,
            &mut memory,
            "sol_get_processed_sibling_instruction",
            [1, u64::MAX, u64::MAX, u64::MAX, u64::MAX],
            0,
            100,
        );
        assert_eq!(memory.heap, before);
    }

    #[test]
    fn dispatch_v2_installs_pending_state_only_after_successful_real_serialized_parse() {
        use {
            crate::{
                serialize::serialize_parameters_with_metadata,
                test_utils::{account, program_account},
            },
            solana_instruction::AccountMeta,
            solana_sdk_ids::bpf_loader,
        };
        let mut h = handler();
        let callee = addr(9);
        let key = addr(1);
        let state = HashMap::from([
            (key, account(h.program_id, 10, b"abc")),
            (callee, program_account(bpf_loader::ID)),
        ]);
        let metas = [
            AccountMeta::new(key, true),
            AccountMeta::new_readonly(callee, false),
        ];
        let serialized =
            serialize_parameters_with_metadata(&state, &metas, &[], &h.program_id).unwrap();
        h.accounts_metadata = serialized.accounts_metadata;
        h.account_state = state;
        let record = h.accounts_metadata[0].vm_addr;
        let mut memory = Memory::new(serialized.input, vec![], 4096, 65_536);
        let base = Memory::HEAP_START;
        memory.write_bytes(base + 64, callee.as_ref()).unwrap();
        memory.write_bytes(base + 128, &[0, 0, 1, 1]).unwrap();
        memory.write_bytes(base + 256, b"ix").unwrap();
        for (i, value) in [base + 64, base + 128, 1, base + 256, 2].iter().enumerate() {
            memory.write_u64(base + i as u64 * 8, *value).unwrap();
        }
        assert!(h.pending_cpi.is_none() && !h.pending_cpi_v2);
        let before = memory.input.clone();
        let heap = memory.heap.clone();
        let compute = meter(0);
        assert!(matches!(
            h.handle(
                "sol_invoke_signed_v2",
                [u64::MAX; 5],
                &mut memory,
                compute.clone()
            ),
            Err(SbpfVmError::MemoryOutOfBounds(..))
        ));
        assert_eq!(compute.get_consumed(), 0);
        assert!(h.pending_cpi.is_none() && !h.pending_cpi_v2);
        memory.write_u8(base + 131, 2).unwrap();
        let compute = meter(946);
        assert!(matches!(
            h.handle(
                "sol_invoke_signed_v2",
                [base, u64::MAX, 0, u64::MAX, u64::MAX],
                &mut memory,
                compute.clone()
            ),
            Err(SbpfVmError::InstructionError(
                solana_instruction_error::InstructionError::InvalidArgument
            ))
        ));
        assert_eq!(compute.get_consumed(), 946);
        assert!(h.pending_cpi.is_none() && !h.pending_cpi_v2);
        memory.write_u8(base + 131, 1).unwrap();
        dispatch(
            &mut h,
            &mut memory,
            "sol_invoke_signed_v2",
            [base, u64::MAX, 0, u64::MAX, u64::MAX],
            0,
            946,
        );
        assert!(h.pending_cpi_v2);
        let request = h.pending_cpi.as_ref().unwrap();
        assert_eq!(
            (request.program_id, request.data.as_slice()),
            (callee, &b"ix"[..])
        );
        assert_eq!(request.accounts.len(), 1);
        assert_eq!(request.accounts[0].pubkey, key);
        assert!(request.accounts[0].is_writable && request.accounts[0].is_signer);
        assert!(request.signers.is_empty());
        assert_eq!(request.caller_accounts.len(), 1);
        let info = &request.caller_accounts[0];
        assert_eq!(
            (
                info.pubkey,
                info.lamports_addr,
                info.data_addr,
                info.data_len
            ),
            (key, record + 72, record + 88, 3)
        );
        assert!(info.is_writable);
        assert_eq!(memory.input, before);
        assert_eq!(memory.heap, heap);
        assert!(h.log_collector.borrow().is_empty());
    }

    #[test]
    fn consume_cpi_compute_units_dedups_and_charges_data() {
        let costs = ExecutionCost::default();
        let a = addr(1);
        let b = addr(2);
        let c = addr(3);
        // `a` is duplicated (should be charged once); `c` has no caller entry.
        let request = CpiRequest {
            program_id: addr(9),
            accounts: vec![meta(a), meta(b), meta(c), meta(a)],
            data: vec![0u8; 800],
            caller_accounts: vec![caller(a, 1000), caller(b, 500)],
            signers: Vec::new(),
        };
        let compute = meter(LIMIT);
        consume_cpi_compute_units(&request, &compute, &costs).unwrap();

        let expected = costs.invoke_units + 3 + 4 + 2;
        assert_eq!(compute.get_consumed(), expected);
    }

    #[test]
    fn consume_cpi_compute_units_no_caller_accounts() {
        let costs = ExecutionCost::default();
        let request = CpiRequest {
            program_id: addr(9),
            accounts: vec![meta(addr(1)), meta(addr(2))],
            data: Vec::new(),
            caller_accounts: Vec::new(),
            signers: Vec::new(),
        };
        let compute = meter(LIMIT);
        consume_cpi_compute_units(&request, &compute, &costs).unwrap();
        assert_eq!(compute.get_consumed(), costs.invoke_units);
    }

    #[test]
    fn consume_cpi_compute_units_out_of_budget() {
        let costs = ExecutionCost::default();
        let request = CpiRequest {
            program_id: addr(9),
            accounts: vec![meta(addr(1))],
            data: Vec::new(),
            caller_accounts: Vec::new(),
            signers: Vec::new(),
        };
        let compute = ComputeMeter::new(10); // less than invoke_units
        assert!(consume_cpi_compute_units(&request, &compute, &costs).is_err());
    }

    #[test]
    fn handle_unknown_syscall_charges_base_and_returns_zero() {
        let mut h = handler();
        let mut memory = make_memory();
        let compute = meter(LIMIT);
        let out = h
            .handle("sol_does_not_exist", [0; 5], &mut memory, compute.clone())
            .unwrap();
        assert_eq!(out, 0);
        assert_eq!(compute.get_consumed(), h.costs.syscall_base_cost);
    }

    #[test]
    fn handle_get_stack_height_reports_handler_height() {
        let mut h = handler();
        let mut memory = make_memory();
        let compute = meter(LIMIT);
        let out = h
            .handle("sol_get_stack_height", [0; 5], &mut memory, compute.clone())
            .unwrap();
        assert_eq!(out, 1);
        assert_eq!(compute.get_consumed(), h.costs.syscall_base_cost);
    }

    #[test]
    fn handle_abort_returns_abort_error() {
        let mut h = handler();
        let mut memory = make_memory();
        let compute = meter(LIMIT);
        let err = h.handle("abort", [0; 5], &mut memory, compute).unwrap_err();
        assert!(matches!(err, SbpfVmError::Abort));
    }

    #[test]
    fn handle_log_64_writes_log() {
        let mut h = handler();
        let mut memory = make_memory();
        let compute = meter(LIMIT);
        h.handle("sol_log_64_", [1, 2, 3, 4, 5], &mut memory, compute)
            .unwrap();
        assert!(!h.log_collector.borrow().is_empty());
    }

    #[test]
    fn handle_remaining_compute_units_reports_remaining() {
        let mut h = handler();
        let mut memory = make_memory();
        let compute = meter(LIMIT);
        let out = h
            .handle(
                "sol_remaining_compute_units",
                [0; 5],
                &mut memory,
                compute.clone(),
            )
            .unwrap();
        // Reports the remaining budget after charging its own cost.
        assert_eq!(out, compute.get_remaining());
    }
}
