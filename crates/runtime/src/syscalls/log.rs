use {
    crate::{config::ExecutionCost, runtime::LogCollector, syscalls::read_vm_slices},
    base64::{Engine, engine::general_purpose::STANDARD as BASE64},
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
    },
};

pub fn sol_log(
    registers: [u64; 5],
    memory: &Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    let msg_ptr = registers[0];
    let msg_len = registers[1];

    compute.consume(costs.syscall_base_cost.max(msg_len))?;

    let msg_bytes = memory.read_bytes(msg_ptr, msg_len as usize)?;
    let msg = String::from_utf8_lossy(msg_bytes);
    log_collector
        .borrow_mut()
        .push(format!("Program log: {}", msg));
    Ok(0)
}

pub fn sol_log_64(
    registers: [u64; 5],
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    compute.consume(costs.log_64_units)?;
    log_collector.borrow_mut().push(format!(
        "Program log: {:#x}, {:#x}, {:#x}, {:#x}, {:#x}",
        registers[0], registers[1], registers[2], registers[3], registers[4]
    ));
    Ok(0)
}

pub fn sol_log_pubkey(
    registers: [u64; 5],
    memory: &Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    compute.consume(costs.log_pubkey_units)?;

    let pubkey_bytes = memory.read_bytes(registers[0], 32)?;
    let pubkey_base58 = bs58::encode(pubkey_bytes).into_string();
    log_collector
        .borrow_mut()
        .push(format!("Program log: {}", pubkey_base58));
    Ok(0)
}

pub fn sol_log_compute_units(
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    compute.consume(costs.syscall_base_cost)?;
    log_collector.borrow_mut().push(format!(
        "Program consumption: {} units remaining",
        compute.get_remaining()
    ));
    Ok(0)
}

pub fn sol_remaining_compute_units(
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    compute.consume(costs.syscall_base_cost)?;
    Ok(compute.get_remaining())
}

pub fn sol_log_data(
    registers: [u64; 5],
    memory: &Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
    log_collector: &LogCollector,
) -> SbpfVmResult<u64> {
    let (fields_addr, fields_len) = (registers[0], registers[1]);

    compute.consume(costs.syscall_base_cost)?;

    let fields = read_vm_slices(memory, fields_addr, fields_len)?;
    compute.consume(costs.syscall_base_cost.saturating_mul(fields.len() as u64))?;
    let data_len = fields
        .iter()
        .fold(0u64, |total, &(_, len)| total.saturating_add(len));
    compute.consume(data_len)?;

    let mut encoded = Vec::with_capacity(fields.len());
    for &(ptr, len) in &fields {
        let len = isize::try_from(len).map_err(|_| SbpfVmError::InvalidLength)?;
        encoded.push(BASE64.encode(memory.read_bytes(ptr, len as usize)?));
    }
    log_collector
        .borrow_mut()
        .push(format!("Program data: {}", encoded.join(" ")));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            runtime::LogCollector,
            syscalls::tests::test_helpers::{costs, make_memory, meter},
        },
        sbpf_vm::{errors::SbpfVmError, memory::Memory},
        std::{cell::RefCell, rc::Rc},
    };

    fn new_log() -> LogCollector {
        Rc::new(RefCell::new(Vec::new()))
    }

    #[test]
    fn log_data_staged_charges_precede_inner_translation_without_partial_logs() {
        for (limit, bad_descriptors, consumed, attempted) in [
            (99, true, 0, Some(100)),
            (100, true, 100, None),
            (299, false, 100, Some(300)),
            (304, false, 300, Some(305)),
            (305, false, 305, None),
        ] {
            let mut memory = make_memory();
            let (addr, count) = setup_fields(&mut memory, &[b"hi", b"abc"]);
            memory.write_u64(addr + 16, u64::MAX).unwrap();
            let compute = meter(limit);
            let log = new_log();
            log.borrow_mut().push("existing".into());
            let error = sol_log_data(
                [
                    if bad_descriptors { u64::MAX } else { addr },
                    count,
                    0,
                    0,
                    0,
                ],
                &memory,
                &compute,
                &costs(),
                &log,
            )
            .unwrap_err();
            if let Some(attempted) = attempted {
                assert!(
                    matches!(error, SbpfVmError::ComputeBudgetExceeded { limit: l, consumed: c } if l == limit && c == attempted)
                );
            } else {
                assert!(matches!(error, SbpfVmError::MemoryOutOfBounds(..)));
            }
            assert_eq!(compute.get_consumed(), consumed);
            assert_eq!(*log.borrow(), ["existing"]);
        }
    }

    #[test]
    fn log_data_empty_fields_and_oversized_lengths_obey_charge_order() {
        let mut memory = make_memory();
        let log = new_log();
        let compute = meter(100);
        assert_eq!(
            sol_log_data([u64::MAX, 0, 0, 0, 0], &memory, &compute, &costs(), &log).unwrap(),
            0
        );
        assert_eq!(compute.get_consumed(), 100);
        assert_eq!(*log.borrow(), ["Program data: "]);
        let (addr, count) = setup_fields(&mut memory, &[b"", b"hi", b""]);
        memory.write_u64(addr, u64::MAX).unwrap();
        memory.write_u64(addr + 32, u64::MAX).unwrap();
        let compute = meter(402);
        sol_log_data([addr, count, 0, 0, 0], &memory, &compute, &costs(), &log).unwrap();
        assert_eq!(log.borrow()[1], "Program data:  aGk= ");
        assert_eq!(compute.get_consumed(), 402);
        memory.write_u64(addr + 8, u64::MAX).unwrap();
        let compute = meter(u64::MAX);
        let before = log.borrow().clone();
        assert!(matches!(
            sol_log_data([addr, 1, 0, 0, 0], &memory, &compute, &costs(), &log),
            Err(SbpfVmError::InvalidLength)
        ));
        assert_eq!(compute.get_consumed(), u64::MAX);
        assert_eq!(*log.borrow(), before);
    }

    #[test]
    fn test_sol_log_basic() {
        let mut memory = make_memory();
        let msg = b"hello world";
        memory.write_bytes(Memory::HEAP_START, msg).unwrap();

        let log = new_log();
        let registers = [Memory::HEAP_START, msg.len() as u64, 0, 0, 0];
        sol_log(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        assert_eq!(log.borrow()[0], "Program log: hello world");
    }

    #[test]
    fn test_sol_log_empty_message() {
        let memory = make_memory();
        let log = new_log();
        let registers = [Memory::HEAP_START, 0, 0, 0, 0];
        sol_log(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        assert_eq!(log.borrow()[0], "Program log: ");
    }

    #[test]
    fn test_sol_log_invalid_utf8_is_lossy() {
        let mut memory = make_memory();
        memory.write_bytes(Memory::HEAP_START, &[0xFF]).unwrap();
        let log = new_log();
        let registers = [Memory::HEAP_START, 1, 0, 0, 0];
        sol_log(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        assert!(log.borrow()[0].starts_with("Program log: "));
    }

    #[test]
    fn test_sol_log_compute_exhausted() {
        let memory = make_memory();
        let log = new_log();
        let registers = [Memory::HEAP_START, 0, 0, 0, 0];
        assert!(matches!(
            sol_log(registers, &memory, &meter(99), &costs(), &log),
            Err(SbpfVmError::ComputeBudgetExceeded { .. })
        ));
    }

    #[test]
    fn test_sol_log_64_format() {
        let log = new_log();
        let registers = [1, 2, 3, 4, 5];
        sol_log_64(registers, &meter(1_000_000), &costs(), &log).unwrap();

        assert_eq!(log.borrow()[0], "Program log: 0x1, 0x2, 0x3, 0x4, 0x5");
    }

    #[test]
    fn test_sol_log_64_zeros() {
        let log = new_log();
        sol_log_64([0, 0, 0, 0, 0], &meter(1_000_000), &costs(), &log).unwrap();
        assert_eq!(log.borrow()[0], "Program log: 0x0, 0x0, 0x0, 0x0, 0x0");
    }

    #[test]
    fn test_sol_log_64_compute_exhausted() {
        let log = new_log();
        assert!(matches!(
            sol_log_64([0; 5], &meter(99), &costs(), &log),
            Err(SbpfVmError::ComputeBudgetExceeded { .. })
        ));
    }

    #[test]
    fn test_sol_log_pubkey_formats_base58() {
        let mut memory = make_memory();
        let pubkey = [0u8; 32];
        memory.write_bytes(Memory::HEAP_START, &pubkey).unwrap();

        let log = new_log();
        let registers = [Memory::HEAP_START, 0, 0, 0, 0];
        sol_log_pubkey(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        let expected = bs58::encode(&pubkey).into_string();
        assert_eq!(log.borrow()[0], format!("Program log: {}", expected));
    }

    #[test]
    fn test_sol_log_pubkey_nonzero() {
        let mut memory = make_memory();
        let mut pubkey = [0u8; 32];
        pubkey[0] = 1;
        memory.write_bytes(Memory::HEAP_START, &pubkey).unwrap();

        let log = new_log();
        let registers = [Memory::HEAP_START, 0, 0, 0, 0];
        sol_log_pubkey(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        let expected = bs58::encode(&pubkey).into_string();
        assert_eq!(log.borrow()[0], format!("Program log: {}", expected));
    }

    #[test]
    fn test_sol_log_compute_units_logs_remaining() {
        let compute = meter(1_000_000);
        let log = new_log();
        sol_log_compute_units(&compute, &costs(), &log).unwrap();

        // After consuming syscall_base_cost=100, remaining = 999_900
        let msg = &log.borrow()[0];
        assert!(msg.starts_with("Program consumption:"));
        assert!(msg.contains("999900 units remaining"));
    }

    #[test]
    fn test_sol_remaining_compute_units_returns_remaining() {
        let compute = meter(1_000);
        let result = sol_remaining_compute_units(&compute, &costs()).unwrap();
        assert_eq!(result, 900);
    }

    #[test]
    fn test_sol_remaining_compute_units_exhausted() {
        let compute = meter(50);
        assert!(matches!(
            sol_remaining_compute_units(&compute, &costs()),
            Err(SbpfVmError::ComputeBudgetExceeded { .. })
        ));
    }

    fn setup_fields(memory: &mut Memory, fields: &[&[u8]]) -> (u64, u64) {
        let fields_addr = Memory::HEAP_START;
        let mut data_addr = Memory::HEAP_START + 1024;
        for (i, field) in fields.iter().enumerate() {
            memory
                .write_u64(fields_addr + (i * 16) as u64, data_addr)
                .unwrap();
            memory
                .write_u64(fields_addr + (i * 16 + 8) as u64, field.len() as u64)
                .unwrap();
            memory.write_bytes(data_addr, field).unwrap();
            data_addr += field.len() as u64;
        }
        (fields_addr, fields.len() as u64)
    }

    #[test]
    fn test_sol_log_data_formats_base64() {
        let mut memory = make_memory();
        let log = new_log();
        let (fields_addr, fields_len) = setup_fields(&mut memory, &[b"hello", b"world"]);

        let registers = [fields_addr, fields_len, 0, 0, 0];
        sol_log_data(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        assert_eq!(log.borrow()[0], "Program data: aGVsbG8= d29ybGQ=");
    }

    #[test]
    fn test_sol_log_data_empty() {
        let memory = make_memory();
        let log = new_log();

        let registers = [Memory::HEAP_START, 0, 0, 0, 0];
        sol_log_data(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        assert_eq!(log.borrow()[0], "Program data: ");
    }

    #[test]
    fn test_sol_log_data_compute_cost() {
        let mut memory = make_memory();
        let log = new_log();
        let (fields_addr, fields_len) = setup_fields(&mut memory, &[b"hi", b"abc"]);

        let compute = meter(1_000_000);
        let registers = [fields_addr, fields_len, 0, 0, 0];
        sol_log_data(registers, &memory, &compute, &costs(), &log).unwrap();

        // syscall_base_cost(100) + 100 * 2 fields + 5 data bytes
        assert_eq!(compute.get_consumed(), 305);
    }

    #[test]
    fn test_sol_log_data_compute_exhausted() {
        let mut memory = make_memory();
        let log = new_log();
        let (fields_addr, fields_len) = setup_fields(&mut memory, &[b"hi"]);

        let registers = [fields_addr, fields_len, 0, 0, 0];
        assert!(matches!(
            sol_log_data(registers, &memory, &meter(150), &costs(), &log),
            Err(SbpfVmError::ComputeBudgetExceeded { .. })
        ));
    }

    #[test]
    fn test_sol_log_data_field_out_of_bounds() {
        let mut memory = make_memory();
        let log = new_log();
        memory
            .write_u64(Memory::HEAP_START, Memory::HEAP_START + u64::from(u32::MAX))
            .unwrap();
        memory.write_u64(Memory::HEAP_START + 8, 8).unwrap();

        let registers = [Memory::HEAP_START, 1, 0, 0, 0];
        assert!(matches!(
            sol_log_data(registers, &memory, &meter(1_000_000), &costs(), &log),
            Err(SbpfVmError::MemoryOutOfBounds(..))
        ));
    }

    #[test]
    fn test_sol_log_data_huge_fields_len_fails_without_allocating() {
        let memory = make_memory();
        let log = new_log();

        let registers = [Memory::HEAP_START, u64::MAX, 0, 0, 0];
        assert!(matches!(
            sol_log_data(registers, &memory, &meter(1_000_000), &costs(), &log),
            Err(SbpfVmError::InvalidLength)
        ));
    }

    #[test]
    fn test_sol_log_data_empty_inner_slice_with_dangling_ptr() {
        let mut memory = make_memory();
        let log = new_log();
        memory.write_u64(Memory::HEAP_START, 1).unwrap();
        memory.write_u64(Memory::HEAP_START + 8, 0).unwrap();

        let registers = [Memory::HEAP_START, 1, 0, 0, 0];
        sol_log_data(registers, &memory, &meter(1_000_000), &costs(), &log).unwrap();

        assert_eq!(log.borrow()[0], "Program data: ");
    }
}
