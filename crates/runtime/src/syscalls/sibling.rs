use {
    crate::{config::ExecutionCost, serialize::effective_account_metas},
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
    },
    solana_address::Address,
    solana_instruction::AccountMeta,
    std::{cell::RefCell, rc::Rc},
};

pub type InstructionTrace = Rc<RefCell<Vec<InstructionRecord>>>;

pub struct InstructionRecord {
    pub parent: Option<usize>,
    pub stack_height: u64,
    pub program_id: Address,
    pub data: Vec<u8>,
    pub accounts: Vec<AccountMeta>,
}

pub(crate) fn record_instruction(
    trace: &InstructionTrace,
    parent: Option<usize>,
    stack_height: u64,
    program_id: Address,
    data: &[u8],
    accounts: &[AccountMeta],
) -> usize {
    let mut trace = trace.borrow_mut();
    let index = trace.len();
    trace.push(InstructionRecord {
        parent,
        stack_height,
        program_id,
        data: data.to_vec(),
        accounts: effective_account_metas(accounts),
    });
    index
}

pub fn sol_get_processed_sibling_instruction(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    trace: &InstructionTrace,
    current: usize,
) -> SbpfVmResult<u64> {
    compute.consume(costs.syscall_base_cost)?;
    let [index, header, program_id, data, accounts] = registers;
    let trace = trace.borrow();
    let Some(current_record) = trace.get(current) else {
        return Ok(0);
    };
    let mut reverse_index = 0u64;
    let mut found = None;
    // Include the current invocation and skip it via index + 1.
    for record in trace[..=current].iter().rev() {
        if record.parent != current_record.parent {
            continue;
        }
        if record.stack_height < current_record.stack_height {
            break;
        }
        if record.stack_height == current_record.stack_height {
            if index.saturating_add(1) == reverse_index {
                found = Some(record);
                break;
            }
            reverse_index = reverse_index.saturating_add(1);
        }
    }
    let Some(record) = found else {
        return Ok(0);
    };
    memory.check_writable(header, 16)?;
    if !memory
        .read_bytes(header, 16)?
        .as_ptr()
        .cast::<u64>()
        .is_aligned()
    {
        return Err(SbpfVmError::UnalignedPointer);
    }
    let data_len = record.data.len() as u64;
    let accounts_len = record.accounts.len() as u64;
    if memory.read_u64(header)? != data_len || memory.read_u64(header + 8)? != accounts_len {
        memory.write_u64(header, data_len)?;
        memory.write_u64(header + 8, accounts_len)?;
        return Ok(1);
    }
    let ranges = [
        (program_id, 32),
        (data, data_len),
        (accounts, accounts_len * 34),
        (header, 16),
    ];
    // Validate every destination before overlap checks or writes.
    for (addr, len) in ranges {
        memory.check_writable(addr, len as usize)?;
    }
    for (i, &(addr, len)) in ranges.iter().enumerate() {
        if len == 0 {
            continue;
        }
        for &(other, other_len) in &ranges[i + 1..] {
            if other_len != 0
                && if addr > other {
                    addr - other < other_len
                } else {
                    other - addr < len
                }
            {
                return Err(SbpfVmError::OverlappingMemoryRegions);
            }
        }
    }
    memory.write_bytes(program_id, record.program_id.as_ref())?;
    memory.write_bytes(data, &record.data)?;
    for (index, meta) in record.accounts.iter().enumerate() {
        let addr = accounts + index as u64 * 34;
        memory.write_bytes(addr, meta.pubkey.as_ref())?;
        memory.write_u8(addr + 32, u8::from(meta.is_signer))?;
        memory.write_u8(addr + 33, u8::from(meta.is_writable))?;
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use {super::*, crate::test_utils::address};
    const HEADER: u64 = Memory::HEAP_START;
    const PROGRAM: u64 = HEADER + 64;
    const DATA: u64 = HEADER + 128;
    const ACCOUNTS: u64 = HEADER + 256;

    fn memory(data: u64, accounts: u64) -> Memory {
        let mut memory = Memory::new(vec![], vec![0xa5; 64], 4096, 4096);
        memory.heap.fill(0xa5);
        memory.write_u64(HEADER, data).unwrap();
        memory.write_u64(HEADER + 8, accounts).unwrap();
        memory
    }
    fn record(trace: &InstructionTrace, parent: Option<usize>, height: u64, seed: u8) -> usize {
        record_instruction(
            trace,
            parent,
            height,
            address(seed),
            &[seed; 3],
            &[AccountMeta::new(address(seed + 1), true)],
        )
    }
    fn call(
        trace: &InstructionTrace,
        current: usize,
        regs: [u64; 5],
        memory: &mut Memory,
    ) -> SbpfVmResult<u64> {
        let compute = ComputeMeter::new(100);
        let result = sol_get_processed_sibling_instruction(
            regs,
            memory,
            &compute,
            &ExecutionCost::default(),
            trace,
            current,
        );
        assert_eq!(compute.get_consumed(), 100);
        result
    }

    #[test]
    fn record_copies_data_and_ordered_effective_privileges() {
        let trace = InstructionTrace::default();
        let mut data = vec![1, 2];
        let mut metas = vec![
            AccountMeta::new_readonly(address(1), true),
            AccountMeta::new(address(2), false),
            AccountMeta::new(address(1), false),
        ];
        assert_eq!(
            record_instruction(&trace, Some(9), 3, address(4), &data, &metas),
            0
        );
        data.fill(99);
        metas[0].pubkey = address(99);
        let trace = trace.borrow();
        let record = &trace[0];
        assert_eq!(
            (record.parent, record.stack_height, record.program_id),
            (Some(9), 3, address(4))
        );
        assert_eq!(record.data, [1, 2]);
        assert_eq!(record.accounts.len(), 3);
        for i in [0, 2] {
            assert_eq!(record.accounts[i], AccountMeta::new(address(1), true));
        }
        assert_eq!(record.accounts[1], AccountMeta::new(address(2), false));
    }

    #[test]
    fn absent_sibling_ignores_pointers_but_never_ignores_charge() {
        let trace = InstructionTrace::default();
        let mut memory = memory(0, 0);
        for current in [0, usize::MAX] {
            assert_eq!(
                call(&trace, current, [u64::MAX; 5], &mut memory).unwrap(),
                0
            );
        }
        record(&trace, None, 1, 1);
        assert_eq!(
            call(
                &trace,
                0,
                [0, u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                &mut memory
            )
            .unwrap(),
            0
        );
        assert!(matches!(
            sol_get_processed_sibling_instruction(
                [u64::MAX; 5],
                &mut memory,
                &ComputeMeter::new(99),
                &ExecutionCost::default(),
                &trace,
                99
            ),
            Err(SbpfVmError::ComputeBudgetExceeded {
                limit: 99,
                consumed: 100
            })
        ));
    }

    #[test]
    fn reverse_lookup_skips_current_descendants_cousins_and_future_records() {
        let trace = InstructionTrace::default();
        record(&trace, None, 1, 1);
        record(&trace, Some(0), 2, 10);
        record(&trace, Some(1), 3, 20);
        record(&trace, Some(0), 2, 30);
        record(&trace, Some(3), 3, 40);
        let current = record(&trace, Some(0), 2, 50);
        record(&trace, Some(0), 2, 60);
        for (index, expected) in [(0, Some(30)), (1, Some(10)), (2, None), (u64::MAX, None)] {
            let mut memory = memory(3, 1);
            let before = memory.heap.clone();
            assert_eq!(
                call(
                    &trace,
                    current,
                    [index, HEADER, PROGRAM, DATA, ACCOUNTS],
                    &mut memory
                )
                .unwrap(),
                u64::from(expected.is_some())
            );
            if let Some(seed) = expected {
                assert_eq!(
                    memory.read_bytes(PROGRAM, 32).unwrap(),
                    address(seed).as_ref()
                );
                assert_eq!(memory.read_bytes(DATA, 3).unwrap(), &[seed; 3]);
                assert_eq!(
                    memory.read_bytes(ACCOUNTS, 32).unwrap(),
                    address(seed + 1).as_ref()
                );
                assert_eq!(memory.read_bytes(ACCOUNTS + 32, 2).unwrap(), &[1, 1]);
            } else {
                assert_eq!(memory.heap, before);
            }
        }
    }

    #[test]
    fn mismatched_lengths_only_write_header_and_matching_zero_lengths_bypass_pointers() {
        let trace = InstructionTrace::default();
        record(&trace, None, 1, 1);
        record(&trace, None, 1, 2);
        for (data, accounts) in [(0, 0), (3, 0), (0, 1)] {
            let mut memory = memory(data, accounts);
            let before = memory.heap[16..].to_vec();
            assert_eq!(
                call(
                    &trace,
                    1,
                    [0, HEADER, u64::MAX, u64::MAX, u64::MAX],
                    &mut memory
                )
                .unwrap(),
                1
            );
            assert_eq!(memory.read_u64(HEADER).unwrap(), 3);
            assert_eq!(memory.read_u64(HEADER + 8).unwrap(), 1);
            assert_eq!(&memory.heap[16..], before);
        }
        let trace = InstructionTrace::default();
        record_instruction(&trace, None, 1, address(7), &[], &[]);
        record(&trace, None, 1, 8);
        let mut memory = memory(0, 0);
        assert_eq!(
            call(
                &trace,
                1,
                [0, HEADER, PROGRAM, u64::MAX, u64::MAX],
                &mut memory
            )
            .unwrap(),
            1
        );
        assert_eq!(memory.read_bytes(PROGRAM, 32).unwrap(), address(7).as_ref());
    }

    #[test]
    fn all_six_range_pairs_overlap_in_both_directions_without_writes() {
        let trace = InstructionTrace::default();
        record(&trace, None, 1, 1);
        record(&trace, None, 1, 2);
        // Address slots: header, program, data, account records.
        for i in 0..4 {
            for j in i + 1..4 {
                for reverse in [false, true] {
                    let mut ptrs = [HEADER, PROGRAM, DATA, ACCOUNTS];
                    let base = Memory::HEAP_START + 512;
                    ptrs[i] = base;
                    ptrs[j] = base + 1;
                    if reverse {
                        ptrs[i] = base + 1;
                        ptrs[j] = base;
                    }
                    // Header must remain aligned so overlap, not alignment, is tested.
                    if i == 0 {
                        ptrs[0] = base + if reverse { 8 } else { 0 };
                        ptrs[j] = base + if reverse { 7 } else { 8 };
                    }
                    let mut memory = memory(3, 1);
                    memory.write_u64(ptrs[0], 3).unwrap();
                    memory.write_u64(ptrs[0] + 8, 1).unwrap();
                    let before = memory.heap.clone();
                    assert!(
                        matches!(
                            call(
                                &trace,
                                1,
                                [0, ptrs[0], ptrs[1], ptrs[2], ptrs[3]],
                                &mut memory
                            ),
                            Err(SbpfVmError::OverlappingMemoryRegions)
                        ),
                        "pair={i},{j}, reverse={reverse}"
                    );
                    assert_eq!(memory.heap, before);
                }
            }
        }
        let mut memory = memory(3, 1);
        assert_eq!(
            call(
                &trace,
                1,
                [0, HEADER, HEADER + 16, HEADER + 48, HEADER + 51],
                &mut memory
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn header_and_destination_validation_order_precedes_overlap_and_writes() {
        let trace = InstructionTrace::default();
        record(&trace, None, 1, 1);
        record(&trace, None, 1, 2);
        for (header, expected) in [(0, 0), (HEADER + 1, 1), (HEADER + 4090, 2), (u64::MAX, 2)] {
            let mut memory = memory(3, 1);
            let before = memory.heap.clone();
            let err = call(
                &trace,
                1,
                [0, header, u64::MAX, u64::MAX, u64::MAX],
                &mut memory,
            )
            .unwrap_err();
            match expected {
                0 => assert!(matches!(err, SbpfVmError::InvalidMemoryAccess(0))),
                1 => assert!(matches!(err, SbpfVmError::UnalignedPointer)),
                _ => assert!(matches!(err, SbpfVmError::MemoryOutOfBounds(..))),
            }
            assert_eq!(memory.heap, before);
        }
        for (program, data, accounts, bad) in [
            (u64::MAX, u64::MAX - 1, u64::MAX - 2, u64::MAX),
            (PROGRAM, u64::MAX - 1, u64::MAX - 2, u64::MAX - 1),
            (PROGRAM, DATA, u64::MAX - 2, u64::MAX - 2),
            (PROGRAM, PROGRAM, u64::MAX, u64::MAX),
        ] {
            let mut memory = memory(3, 1);
            let before = memory.heap.clone();
            assert!(
                matches!(call(&trace, 1, [0, HEADER, program, data, accounts], &mut memory), Err(SbpfVmError::MemoryOutOfBounds(addr, 0)) if addr == bad)
            );
            assert_eq!(memory.heap, before);
        }
    }

    #[test]
    fn synthetic_same_parent_height_inconsistency_exercises_defensive_height_branches() {
        for height in [1, 3] {
            let trace = InstructionTrace::default();
            record(&trace, None, height, 1);
            record(&trace, None, 2, 2);
            assert_eq!(
                call(
                    &trace,
                    1,
                    [0, u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                    &mut memory(0, 0)
                )
                .unwrap(),
                0
            );
        }
    }
}
