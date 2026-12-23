use {
    crate::{
        config::ExecutionCost,
        cpi::request::{CallerAccountInfo, CpiAccountMeta, CpiRequest},
        runtime::LogCollector,
        serialize::{MAX_PERMITTED_DATA_INCREASE, SerializedAccountMetadata},
        syscalls::{RuntimeSyscallHandler, read_vm_slices},
    },
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
    },
    solana_account::Account,
    solana_address::Address,
    solana_instruction::AccountMeta,
    solana_instruction_error::InstructionError,
    solana_loader_v3_interface::instruction as loader,
    solana_sdk_ids::{
        bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, ed25519_program, native_loader,
        secp256k1_program, secp256r1_program,
    },
    std::collections::HashMap,
};

fn read_aligned(memory: &Memory, addr: u64, len: u64, alignment: usize) -> SbpfVmResult<&[u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    let len = isize::try_from(len).map_err(|_| SbpfVmError::InvalidLength)?;
    let bytes = memory.read_bytes(addr, len as usize)?;
    if bytes.as_ptr().addr() % alignment != 0 {
        return Err(SbpfVmError::UnalignedPointer);
    }
    Ok(bytes)
}

fn charge_bytes(compute: &ComputeMeter, costs: &ExecutionCost, bytes: u64) -> SbpfVmResult<()> {
    compute.consume(
        bytes
            .checked_div(costs.cpi_bytes_per_unit)
            .unwrap_or(u64::MAX),
    )
}

pub fn parse_invoke_signed(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    caller: &RuntimeSyscallHandler,
) -> SbpfVmResult<CpiRequest> {
    let costs = &caller.costs;
    let caller_program_id = &caller.program_id;
    let metadata = &caller.accounts_metadata;
    let account_state = &caller.account_state;
    let logs = &caller.log_collector;
    let [instruction, seeds, seeds_len, _, _] = registers;
    // V2 translates its header before the normal invoke charge.
    read_aligned(memory, instruction, 40, 8)?;
    compute.consume(costs.invoke_units)?;
    let program_id = Address::new_from_array(
        memory
            .read_bytes(memory.read_u64(instruction)?, 32)?
            .try_into()
            .unwrap(),
    );
    let metas_addr = memory.read_u64(instruction + 8)?;
    let metas_len = memory.read_u64(instruction + 16)?;
    let raw_metas = read_aligned(memory, metas_addr, metas_len.saturating_mul(4), 2)?;
    let data_addr = memory.read_u64(instruction + 24)?;
    let data_len = memory.read_u64(instruction + 32)?;
    let data = read_aligned(memory, data_addr, data_len, 1)?;
    if metas_len > 255 {
        return Err(SbpfVmError::MaxInstructionAccountsExceeded {
            num_accounts: metas_len,
            max_accounts: 255,
        });
    }
    if data_len > 10_240 {
        return Err(SbpfVmError::MaxInstructionDataLenExceeded {
            data_len,
            max_data_len: 10_240,
        });
    }
    let divisor = costs.cpi_bytes_per_unit;
    compute.consume(
        data_len
            .checked_div(divisor)
            .unwrap_or(u64::MAX)
            .saturating_add(
                metas_len
                    .saturating_mul(34)
                    .checked_div(divisor)
                    .unwrap_or(u64::MAX),
            ),
    )?;
    let mut accounts = Vec::with_capacity(metas_len as usize);
    let mut indices = Vec::with_capacity(metas_len as usize);
    for meta in raw_metas.as_chunks::<4>().0 {
        if meta[3] > 1 || meta[2] > 1 {
            return Err(InstructionError::InvalidArgument.into());
        }
        let index = u16::from_le_bytes([meta[0], meta[1]]) as usize;
        let caller = metadata
            .get(index)
            .ok_or(InstructionError::MissingAccount)?;
        accounts.push(CpiAccountMeta {
            pubkey: caller.pubkey,
            is_signer: meta[3] != 0,
            is_writable: meta[2] != 0,
        });
        indices.push(index);
    }
    let data = data.to_vec();
    let signers = translate_signers(memory, seeds, seeds_len, caller_program_id)?;
    if native_loader::check_id(&program_id)
        || bpf_loader::check_id(&program_id)
        || bpf_loader_deprecated::check_id(&program_id)
        || (bpf_loader_upgradeable::check_id(&program_id)
            && !(loader::is_upgrade_instruction(&data)
                || loader::is_set_authority_instruction(&data)
                || loader::is_set_authority_checked_instruction(&data)
                || loader::is_close_instruction(&data)))
        || ed25519_program::check_id(&program_id)
        || secp256k1_program::check_id(&program_id)
        || secp256r1_program::check_id(&program_id)
    {
        return Err(SbpfVmError::ProgramNotSupported(program_id.to_string()));
    }
    // Build effective callee privileges before checking them, retaining duplicate positions.
    for index in 0..accounts.len() {
        let mut signer = false;
        let mut writable = false;
        for other in &accounts {
            if other.pubkey == accounts[index].pubkey {
                signer |= other.is_signer;
                writable |= other.is_writable;
            }
        }
        accounts[index].is_signer = signer;
        accounts[index].is_writable = writable;
    }
    if !account_state.contains_key(&program_id) {
        logs.borrow_mut()
            .push(format!("Unknown program {program_id}"));
        return Err(InstructionError::MissingAccount.into());
    }
    let mut seen = Vec::new();
    for meta in &accounts {
        if seen.contains(&meta.pubkey) {
            continue;
        }
        seen.push(meta.pubkey);
        let caller = metadata
            .iter()
            .find(|caller| caller.pubkey == meta.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        if meta.is_writable && !caller.is_writable {
            logs.borrow_mut()
                .push(format!("{}'s writable privilege escalated", meta.pubkey));
            return Err(InstructionError::PrivilegeEscalation.into());
        }
        if meta.is_signer && !caller.is_signer && !signers.contains(&meta.pubkey) {
            logs.borrow_mut()
                .push(format!("{}'s signer privilege escalated", meta.pubkey));
            return Err(InstructionError::PrivilegeEscalation.into());
        }
    }
    if !metadata.iter().any(|meta| meta.pubkey == program_id) {
        logs.borrow_mut()
            .push(format!("Unknown program {program_id}"));
        return Err(InstructionError::MissingAccount.into());
    }
    // Account-info translation happens only after instruction/seed/privilege validation.
    if metas_addr.saturating_add(metas_len.saturating_mul(4)) >= Memory::INPUT_START {
        return Err(SbpfVmError::InvalidPointer);
    }
    read_aligned(memory, metas_addr, metas_len.saturating_mul(4), 2)?;
    charge_bytes(compute, costs, metas_len.saturating_mul(80))?;
    let mut keys = Vec::with_capacity(indices.len());
    for &index in &indices {
        let caller = &metadata[index];
        keys.push(Address::new_from_array(
            memory
                .read_bytes(caller.vm_addr + 8, 32)?
                .try_into()
                .unwrap(),
        ));
    }
    let mut caller_accounts = Vec::new();
    seen.clear();
    for meta in &accounts {
        if seen.contains(&meta.pubkey) {
            continue;
        }
        seen.push(meta.pubkey);
        let caller = metadata
            .iter()
            .find(|caller| caller.pubkey == meta.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        let state = account_state
            .get(&meta.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        if caller.executable {
            charge_bytes(compute, costs, state.data.len() as u64)?;
            continue;
        }
        let position = keys
            .iter()
            .position(|key| *key == meta.pubkey)
            .ok_or_else(|| {
                logs.borrow_mut().push(format!(
                    "Instruction references an unknown account {}",
                    meta.pubkey
                ));
                SbpfVmError::from(InstructionError::MissingAccount)
            })?;
        if metadata[indices[position]].vm_addr != caller.vm_addr {
            return Err(SbpfVmError::InvalidPointer);
        }
        memory.check_writable(caller.vm_addr, 88)?;
        read_aligned(memory, caller.vm_addr, 88, 8)?;
        let data_len = memory.read_u64(caller.vm_addr + 80)?;
        if data_len
            > caller
                .original_data_len
                .saturating_add(MAX_PERMITTED_DATA_INCREASE) as u64
        {
            return Err(InstructionError::InvalidRealloc.into());
        }
        charge_bytes(compute, costs, data_len)?;
        caller_accounts.push(CallerAccountInfo {
            pubkey: caller.pubkey,
            lamports_addr: caller.vm_addr + 72,
            data_addr: caller.vm_addr + 88,
            data_len,
            owner_addr: caller.vm_addr + 40,
            vm_data_len_addr: caller.vm_addr + 80,
            is_writable: meta.is_writable,
        });
    }
    // The local VM copies account data; validate those copies using caller privileges,
    // rather than trusting mutated flags, keys, lengths, or owners in input memory.
    for info in &caller_accounts {
        let caller = metadata
            .iter()
            .find(|caller| caller.pubkey == info.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        let state = &account_state[&info.pubkey];
        validate_caller_changes(memory, info, caller, state, caller_program_id)?;
    }
    Ok(CpiRequest {
        program_id,
        accounts,
        data,
        caller_accounts,
        signers,
    })
}

fn translate_signers(
    memory: &Memory,
    addr: u64,
    len: u64,
    program_id: &Address,
) -> SbpfVmResult<Vec<Address>> {
    let signers = read_vm_slices(memory, addr, len)?;
    if signers.len() > 16 {
        return Err(SbpfVmError::TooManySigners);
    }
    signers
        .into_iter()
        .map(|(addr, len)| {
            let descriptors = read_vm_slices(memory, addr, len)?;
            if descriptors.len() > 16 {
                return Err(InstructionError::MaxSeedLengthExceeded.into());
            }
            let seeds = descriptors
                .into_iter()
                .map(|(addr, len)| read_aligned(memory, addr, len, 1))
                .collect::<SbpfVmResult<Vec<_>>>()?;
            Address::create_program_address(&seeds, program_id)
                .map_err(|err| SbpfVmError::BadSeeds(err.to_string()))
        })
        .collect()
}

fn validate_account_changes(
    state: &Account,
    lamports: u64,
    data: &[u8],
    owner: &Address,
    is_writable: bool,
    program_id: &Address,
) -> SbpfVmResult<()> {
    if lamports != state.lamports {
        if state.owner != *program_id && lamports < state.lamports {
            return Err(InstructionError::ExternalAccountLamportSpend.into());
        }
        if !is_writable {
            return Err(InstructionError::ReadonlyLamportChange.into());
        }
    }
    if data != state.data {
        if data.len() > 10 * 1024 * 1024 {
            return Err(InstructionError::InvalidRealloc.into());
        }
        if !is_writable {
            return Err(InstructionError::ReadonlyDataModified.into());
        }
        if state.owner != *program_id {
            return Err(InstructionError::ExternalAccountDataModified.into());
        }
    }
    if *owner != state.owner
        && (state.owner != *program_id || !is_writable || data.iter().any(|byte| *byte != 0))
    {
        return Err(InstructionError::ModifiedProgramId.into());
    }
    Ok(())
}

fn validate_caller_changes(
    memory: &Memory,
    info: &CallerAccountInfo,
    caller: &SerializedAccountMetadata,
    state: &Account,
    program_id: &Address,
) -> SbpfVmResult<()> {
    let owner =
        Address::new_from_array(memory.read_bytes(info.owner_addr, 32)?.try_into().unwrap());
    validate_account_changes(
        state,
        memory.read_u64(info.lamports_addr)?,
        memory.read_bytes(info.data_addr, info.data_len as usize)?,
        &owner,
        caller.is_writable,
        program_id,
    )
}

pub(crate) fn validate_builtin_changes(
    metas: &[AccountMeta],
    before: &HashMap<Address, Account>,
    after: &HashMap<Address, Account>,
    program_id: &Address,
) -> SbpfVmResult<()> {
    let mut seen = Vec::new();
    let mut lamports_delta = 0i128;
    for meta in metas {
        if seen.contains(&meta.pubkey) {
            continue;
        }
        seen.push(meta.pubkey);
        let original = before
            .get(&meta.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        let updated = after
            .get(&meta.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        validate_account_changes(
            original,
            updated.lamports,
            &updated.data,
            &updated.owner,
            meta.is_writable,
            program_id,
        )?;
        lamports_delta += i128::from(updated.lamports) - i128::from(original.lamports);
    }
    if lamports_delta != 0 {
        return Err(InstructionError::UnbalancedInstruction.into());
    }
    Ok(())
}

pub(crate) fn sync_from_vm(
    memory: &Memory,
    metadata: &[SerializedAccountMetadata],
    referenced: Option<&[CallerAccountInfo]>,
    accounts: &mut HashMap<Address, Account>,
    program_id: &Address,
) -> SbpfVmResult<()> {
    let mut seen = Vec::new();
    let mut updates = Vec::new();
    let mut lamports_delta = 0i128;
    for caller in metadata {
        if referenced.is_some_and(|infos| !infos.iter().any(|info| info.pubkey == caller.pubkey)) {
            continue;
        }
        if seen.contains(&caller.pubkey) {
            continue;
        }
        seen.push(caller.pubkey);
        let state = accounts
            .get(&caller.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        let data_len = memory.read_u64(caller.vm_addr + 80)?;
        if data_len
            > caller
                .original_data_len
                .saturating_add(MAX_PERMITTED_DATA_INCREASE) as u64
        {
            return Err(InstructionError::InvalidRealloc.into());
        }
        let info = CallerAccountInfo {
            pubkey: caller.pubkey,
            lamports_addr: caller.vm_addr + 72,
            data_addr: caller.vm_addr + 88,
            data_len,
            owner_addr: caller.vm_addr + 40,
            vm_data_len_addr: caller.vm_addr + 80,
            is_writable: caller.is_writable,
        };
        validate_caller_changes(memory, &info, caller, state, program_id)?;
        let mut updated = state.clone();
        updated.lamports = memory.read_u64(info.lamports_addr)?;
        updated.data = memory
            .read_bytes(info.data_addr, data_len as usize)?
            .to_vec();
        updated.owner =
            Address::new_from_array(memory.read_bytes(info.owner_addr, 32)?.try_into().unwrap());
        lamports_delta += i128::from(updated.lamports) - i128::from(state.lamports);
        updates.push((caller.pubkey, updated));
    }
    if lamports_delta != 0 {
        return Err(InstructionError::UnbalancedInstruction.into());
    }
    accounts.extend(updates);
    Ok(())
}

pub(crate) fn sync_to_caller(
    memory: &mut Memory,
    infos: &[CallerAccountInfo],
    metadata: &[SerializedAccountMetadata],
    accounts: &HashMap<Address, Account>,
    logs: &LogCollector,
) -> SbpfVmResult<()> {
    for info in infos {
        if !info.is_writable {
            continue;
        }
        let account = accounts
            .get(&info.pubkey)
            .ok_or(InstructionError::MissingAccount)?;
        let original_len = metadata
            .iter()
            .find(|meta| meta.pubkey == info.pubkey)
            .ok_or(InstructionError::MissingAccount)?
            .original_data_len;
        memory.write_u64(info.lamports_addr, account.lamports)?;
        memory.write_bytes(info.owner_addr, account.owner.as_ref())?;
        if account.data.len() > original_len.saturating_add(MAX_PERMITTED_DATA_INCREASE) {
            logs.borrow_mut().push(format!(
                "Account data size realloc limited to {MAX_PERMITTED_DATA_INCREASE} in inner \
                 instructions"
            ));
            return Err(InstructionError::InvalidRealloc.into());
        }
        if account.data.len() < info.data_len as usize {
            memory.write_bytes(
                info.data_addr + account.data.len() as u64,
                &vec![0; info.data_len as usize - account.data.len()],
            )?;
        }
        memory.write_u64(info.vm_data_len_addr, account.data.len() as u64)?;
        memory.write_bytes(info.data_addr, &account.data)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            config::SysvarContext,
            serialize::serialize_parameters_with_metadata,
            test_utils::{account, program_account},
        },
    };
    const HEADER: u64 = Memory::HEAP_START;
    const PROGRAM_KEY: u64 = HEADER + 64;
    const METAS: u64 = HEADER + 128;
    const DATA: u64 = HEADER + 2048;
    const SEEDS: u64 = HEADER + 16_384;
    const CALLER: Address = Address::new_from_array([200; 32]);
    const CALLEE: Address = Address::new_from_array([201; 32]);
    const A: Address = Address::new_from_array([1; 32]);
    const B: Address = Address::new_from_array([2; 32]);

    struct Fixture {
        memory: Memory,
        handler: RuntimeSyscallHandler,
    }

    impl Fixture {
        fn with(metas: Vec<AccountMeta>, state: HashMap<Address, Account>) -> Self {
            let serialized =
                serialize_parameters_with_metadata(&state, &metas, &[], &CALLER).unwrap();
            let mut handler = RuntimeSyscallHandler::new(
                ExecutionCost {
                    invoke_units: 10,
                    cpi_bytes_per_unit: 1,
                    ..ExecutionCost::default()
                },
                CALLER,
                SysvarContext::default(),
                LogCollector::default(),
            );
            handler.accounts_metadata = serialized.accounts_metadata;
            handler.account_state = state;
            let memory = Memory::new(serialized.input, vec![0; 128], 4096, 65_536);
            let mut f = Self { memory, handler };
            f.instruction(CALLEE, &[(0, 1, 1)], b"ix");
            f
        }

        fn new() -> Self {
            Self::with(
                vec![
                    AccountMeta::new(A, true),
                    AccountMeta::new(B, false),
                    AccountMeta::new_readonly(CALLEE, false),
                ],
                HashMap::from([
                    (A, account(CALLER, 100, b"abc")),
                    (B, account(CALLER, 200, b"defg")),
                    (CALLEE, program_account(bpf_loader::ID)),
                ]),
            )
        }

        fn instruction(&mut self, program: Address, metas: &[(u16, u8, u8)], data: &[u8]) {
            self.memory
                .write_bytes(PROGRAM_KEY, program.as_ref())
                .unwrap();
            for (i, &(index, writable, signer)) in metas.iter().enumerate() {
                let mut raw = index.to_le_bytes().to_vec();
                raw.extend([writable, signer]);
                self.memory.write_bytes(METAS + i as u64 * 4, &raw).unwrap();
            }
            self.memory.write_bytes(DATA, data).unwrap();
            for (i, value) in [
                PROGRAM_KEY,
                METAS,
                metas.len() as u64,
                DATA,
                data.len() as u64,
            ]
            .iter()
            .enumerate()
            {
                self.memory
                    .write_u64(HEADER + i as u64 * 8, *value)
                    .unwrap();
            }
        }

        fn parse(&mut self, limit: u64) -> (SbpfVmResult<CpiRequest>, u64) {
            let compute = ComputeMeter::new(limit);
            let result = parse_invoke_signed(
                [HEADER, u64::MAX, 0, u64::MAX, u64::MAX],
                &mut self.memory,
                &compute,
                &self.handler,
            );
            (result, compute.get_consumed())
        }

        fn record(&self, index: usize) -> u64 {
            self.handler.accounts_metadata[index].vm_addr
        }

        fn infos(&mut self) -> Vec<CallerAccountInfo> {
            self.parse(1_000_000).0.unwrap().caller_accounts
        }
    }

    fn instruction_error<T>(result: SbpfVmResult<T>, expected: InstructionError) {
        let err = result
            .err()
            .expect("expected an InstructionError, got success");
        assert!(
            matches!(&err, SbpfVmError::InstructionError(actual) if *actual == expected),
            "expected {expected:?}, got {err:?}"
        );
    }

    /// Header pointer, account count, and data size violations reject before any
    /// translation runs.
    #[test]
    fn parse_rejects_bad_header_and_limits() {
        for header in [HEADER + 1, HEADER + 65_520] {
            let mut f = Fixture::new();
            let compute = ComputeMeter::new(0);
            let result = parse_invoke_signed(
                [header, u64::MAX, u64::MAX, 0, 0],
                &mut f.memory,
                &compute,
                &f.handler,
            );
            if header == HEADER + 1 {
                assert!(matches!(result, Err(SbpfVmError::UnalignedPointer)));
            } else {
                assert!(matches!(result, Err(SbpfVmError::MemoryOutOfBounds(..))));
            }
            assert_eq!(compute.get_consumed(), 0);
        }
        for (field, invalid_length) in [(0, false), (8, false), (16, true), (24, false), (32, true)]
        {
            let mut f = Fixture::new();
            f.memory.write_u64(HEADER + field, u64::MAX).unwrap();
            let (result, consumed) = f.parse(10);
            if invalid_length {
                assert!(matches!(result, Err(SbpfVmError::InvalidLength)));
            } else {
                assert!(matches!(
                    result,
                    Err(SbpfVmError::MemoryOutOfBounds(u64::MAX, 0))
                ));
            }
            assert_eq!(consumed, 10);
        }
        let mut f = Fixture::new();
        f.memory.write_u64(HEADER + 8, METAS + 1).unwrap();
        f.memory.write_u64(HEADER + 16, 1).unwrap();
        assert!(matches!(f.parse(10).0, Err(SbpfVmError::UnalignedPointer)));
        let mut f = Fixture::new();
        f.instruction(CALLEE, &[], &[]);
        f.memory.write_u64(HEADER + 8, Memory::INPUT_START).unwrap();
        f.memory.write_u64(HEADER + 16, 0).unwrap();
        assert!(matches!(f.parse(12).0, Err(SbpfVmError::InvalidPointer)));
        let mut f = Fixture::new();
        f.instruction(CALLEE, &vec![(0, 0, 0); 256], &[]);
        let (result, consumed) = f.parse(1_000_000);
        assert!(matches!(
            result,
            Err(SbpfVmError::MaxInstructionAccountsExceeded {
                num_accounts: 256,
                max_accounts: 255
            })
        ));
        assert_eq!(consumed, 10);
        let mut f = Fixture::new();
        f.instruction(CALLEE, &[(0, 0, 0)], &vec![7; 10_241]);
        let (result, consumed) = f.parse(1_000_000);
        assert!(matches!(
            result,
            Err(SbpfVmError::MaxInstructionDataLenExceeded {
                data_len: 10_241,
                max_data_len: 10_240
            })
        ));
        assert_eq!(consumed, 10);
        let mut f = Fixture::new();
        f.instruction(CALLEE, &[(u16::MAX, 2, 0)], &[]);
        instruction_error(f.parse(44).0, InstructionError::InvalidArgument);
        let mut f = Fixture::new();
        f.instruction(CALLEE, &[(3, 0, 0)], &[]);
        instruction_error(f.parse(44).0, InstructionError::MissingAccount);
    }

    /// Duplicate account positions merge into one request; privilege escalation
    /// and unsupported or mismatched program owners are rejected.
    #[test]
    fn parse_merges_duplicates_and_rejects_gates() {
        let state = HashMap::from([
            (A, account(CALLER, 100, b"abc")),
            (CALLEE, program_account(bpf_loader::ID)),
        ]);
        let mut f = Fixture::with(
            vec![
                AccountMeta::new_readonly(A, true),
                AccountMeta::new(A, false),
                AccountMeta::new_readonly(CALLEE, false),
            ],
            state,
        );
        f.instruction(CALLEE, &[(0, 0, 1), (1, 1, 0)], &[]);
        let request = f.parse(241).0.unwrap();
        assert_eq!(request.accounts.len(), 2);
        assert_eq!(request.caller_accounts.len(), 1);
        assert!(
            request
                .accounts
                .iter()
                .all(|m| m.is_signer && m.is_writable)
        );
        f.handler.accounts_metadata[0].is_writable = false;
        f.memory.write_u8(f.record(0) + 2, 1).unwrap();
        instruction_error(f.parse(1_000_000).0, InstructionError::PrivilegeEscalation);
        assert_eq!(
            f.handler.log_collector.borrow().last().unwrap(),
            &format!("{A}'s writable privilege escalated")
        );
        let mut f = Fixture::new();
        f.handler.accounts_metadata[0].is_signer = false;
        f.instruction(CALLEE, &[(0, 0, 1)], &[]);
        instruction_error(f.parse(1_000_000).0, InstructionError::PrivilegeEscalation);
        assert_eq!(
            f.handler.log_collector.borrow().last().unwrap(),
            &format!("{A}'s signer privilege escalated")
        );
        let mut f = Fixture::new();
        f.handler.account_state.remove(&CALLEE);
        instruction_error(f.parse(1_000_000).0, InstructionError::MissingAccount);
        assert_eq!(
            f.handler.log_collector.borrow().last().unwrap(),
            &format!("Unknown program {CALLEE}")
        );
        let mut f = Fixture::new();
        f.handler.accounts_metadata.pop();
        instruction_error(f.parse(1_000_000).0, InstructionError::MissingAccount);
        assert_eq!(
            f.handler.log_collector.borrow().last().unwrap(),
            &format!("Unknown program {CALLEE}")
        );
        for program in [
            native_loader::ID,
            bpf_loader::ID,
            bpf_loader_deprecated::ID,
            ed25519_program::ID,
            secp256k1_program::ID,
            secp256r1_program::ID,
            bpf_loader_upgradeable::ID,
        ] {
            let mut f = Fixture::new();
            f.instruction(program, &[], &[]);
            assert!(
                matches!(f.parse(10).0, Err(SbpfVmError::ProgramNotSupported(p)) if p == program.to_string())
            );
        }
        let mut f = Fixture::with(
            vec![AccountMeta::new_readonly(bpf_loader_upgradeable::ID, false)],
            HashMap::from([(
                bpf_loader_upgradeable::ID,
                program_account(native_loader::ID),
            )]),
        );
        f.instruction(bpf_loader_upgradeable::ID, &[], &[3, 0, 0, 0]);
        assert!(f.parse(1000).0.is_ok());
    }

    /// Signer seed translation succeeds for a valid PDA and rejects every
    /// malformed seed table.
    #[test]
    fn translate_signers_success_and_errors() {
        let (pda, bump) = Address::find_program_address(&[b"seed"], &CALLER);
        let mut f = Fixture::with(
            vec![
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(CALLEE, false),
            ],
            HashMap::from([
                (pda, account(CALLER, 1, &[])),
                (CALLEE, program_account(bpf_loader::ID)),
            ]),
        );
        f.memory.write_bytes(SEEDS + 1024, b"seed").unwrap();
        f.memory.write_u8(SEEDS + 1032, bump).unwrap();
        for (addr, value) in [
            (SEEDS, SEEDS + 64),
            (SEEDS + 8, 2),
            (SEEDS + 64, SEEDS + 1024),
            (SEEDS + 72, 4),
            (SEEDS + 80, SEEDS + 1032),
            (SEEDS + 88, 1),
        ] {
            f.memory.write_u64(addr, value).unwrap();
        }
        assert_eq!(
            translate_signers(&f.memory, SEEDS, 1, &CALLER).unwrap(),
            [pda]
        );
        assert!(matches!(
            translate_signers(&f.memory, SEEDS, 17, &CALLER),
            Err(SbpfVmError::TooManySigners)
        ));
        assert!(matches!(
            translate_signers(&f.memory, SEEDS, u64::MAX, &CALLER),
            Err(SbpfVmError::InvalidLength)
        ));
        assert!(matches!(
            translate_signers(&f.memory, u64::MAX, 1, &CALLER),
            Err(SbpfVmError::MemoryOutOfBounds(..))
        ));
        f.memory.write_u64(SEEDS + 8, 17).unwrap();
        instruction_error(
            translate_signers(&f.memory, SEEDS, 1, &CALLER),
            InstructionError::MaxSeedLengthExceeded,
        );
        f.memory.write_u64(SEEDS + 8, 1).unwrap();
        f.memory.write_u64(SEEDS + 72, 33).unwrap();
        assert!(matches!(
            translate_signers(&f.memory, SEEDS, 1, &CALLER),
            Err(SbpfVmError::BadSeeds(_))
        ));
        f.memory.write_u64(SEEDS + 72, u64::MAX).unwrap();
        assert!(matches!(
            translate_signers(&f.memory, SEEDS, 1, &CALLER),
            Err(SbpfVmError::InvalidLength)
        ));
        assert!(
            translate_signers(&f.memory, u64::MAX, 0, &CALLER)
                .unwrap()
                .is_empty()
        );
        let bad = (0_u8..=255)
            .find(|v| Address::create_program_address(&[&[*v]], &CALLER).is_err())
            .unwrap();
        f.memory.write_u64(SEEDS + 72, 1).unwrap();
        f.memory.write_u8(SEEDS + 1024, bad).unwrap();
        assert!(matches!(
            translate_signers(&f.memory, SEEDS, 1, &CALLER),
            Err(SbpfVmError::BadSeeds(_))
        ));
    }

    /// Late-stage translation rejects metadata mismatches before the
    /// request is accepted.
    #[test]
    fn late_translation_rejects_metadata_mismatches() {
        let mut f = Fixture::new();
        f.memory.write_bytes(f.record(0) + 8, B.as_ref()).unwrap();
        instruction_error(f.parse(1_000_000).0, InstructionError::MissingAccount);
        assert_eq!(
            f.handler.log_collector.borrow().last().unwrap(),
            &format!("Instruction references an unknown account {A}")
        );
        let mut f = Fixture::new();
        f.memory.write_u64(f.record(0) + 80, 10_244).unwrap();
        instruction_error(f.parse(1_000_000).0, InstructionError::InvalidRealloc);
        let mut f = Fixture::new();
        f.memory.write_u64(f.record(0) + 80, 10_243).unwrap();
        assert_eq!(
            f.parse(1_000_000).0.unwrap().caller_accounts[0].data_len,
            10_243
        );
        let mut f = Fixture::new();
        f.handler.account_state.remove(&A);
        instruction_error(f.parse(1_000_000).0, InstructionError::MissingAccount);
        let mut executable = account(CALLER, 100, &[7; 7]);
        executable.executable = true;
        let mut f = Fixture::with(
            vec![
                AccountMeta::new_readonly(A, false),
                AccountMeta::new_readonly(CALLEE, false),
            ],
            HashMap::from([(A, executable), (CALLEE, program_account(bpf_loader::ID))]),
        );
        f.instruction(CALLEE, &[(0, 0, 0), (0, 0, 0)], &[]);
        f.memory.write_u64(f.record(0) + 80, u64::MAX).unwrap();
        let (request, consumed) = f.parse(245);
        assert!(request.unwrap().caller_accounts.is_empty());
        assert_eq!(consumed, 10 + 68 + 160 + 7);
        let mut f = Fixture::new();
        f.handler.accounts_metadata[1].pubkey = A;
        f.memory.write_bytes(f.record(1) + 8, A.as_ref()).unwrap();
        f.instruction(CALLEE, &[(1, 0, 0)], &[]);
        assert!(matches!(
            f.parse(1_000_000).0,
            Err(SbpfVmError::InvalidPointer)
        ));
        for record in [0, Memory::INPUT_START + 9] {
            let mut f = Fixture::new();
            f.handler.accounts_metadata[0].vm_addr = record;
            if record == 0 {
                f.memory.rodata[8..40].copy_from_slice(A.as_ref());
            } else {
                f.memory.write_bytes(record + 8, A.as_ref()).unwrap();
            }
            let result = f.parse(1_000_000).0;
            if record == 0 {
                assert!(matches!(result, Err(SbpfVmError::InvalidMemoryAccess(0))));
            } else {
                assert!(matches!(result, Err(SbpfVmError::UnalignedPointer)));
            }
        }
    }

    /// Caller account change validation: the accept path, every readonly and
    /// external violation, and the 10 MB realloc cap.
    #[test]
    fn validate_account_changes_errors_and_accept() {
        let owned = account(CALLER, 100, b"abc");
        let external = account(CALLEE, 100, b"abc");
        for (state, lamports, data, owner, writable, expected) in [
            (
                &external,
                99,
                &b"bad"[..],
                CALLER,
                false,
                InstructionError::ExternalAccountLamportSpend,
            ),
            (
                &owned,
                101,
                &b"bad"[..],
                CALLEE,
                false,
                InstructionError::ReadonlyLamportChange,
            ),
            (
                &owned,
                100,
                &b"bad"[..],
                CALLEE,
                false,
                InstructionError::ReadonlyDataModified,
            ),
            (
                &external,
                100,
                &b"bad"[..],
                CALLER,
                true,
                InstructionError::ExternalAccountDataModified,
            ),
            (
                &owned,
                100,
                &b"abc"[..],
                CALLEE,
                true,
                InstructionError::ModifiedProgramId,
            ),
        ] {
            instruction_error(
                validate_account_changes(state, lamports, data, &owner, writable, &CALLER),
                expected,
            );
        }
        assert!(validate_account_changes(&owned, 99, b"changed", &CALLER, true, &CALLER).is_ok());
        assert!(validate_account_changes(&owned, 100, &[0; 3], &CALLEE, true, &CALLER).is_ok());
        let huge = vec![0; 10 * 1024 * 1024 + 1];
        instruction_error(
            validate_account_changes(&external, 100, &huge, &CALLER, false, &CALLER),
            InstructionError::InvalidRealloc,
        );
    }

    /// Builtin change validation: conserved lamport transfers are accepted, and
    /// imbalances or missing before/after state are rejected.
    #[test]
    fn validate_builtin_changes_errors_and_accept() {
        let before = HashMap::from([
            (A, account(CALLER, 100, b"a")),
            (B, account(CALLER, 200, b"b")),
        ]);
        let metas = [
            AccountMeta::new(A, false),
            AccountMeta::new(B, false),
            AccountMeta::new(A, false),
        ];
        let mut after = before.clone();
        after.get_mut(&A).unwrap().lamports = 90;
        after.get_mut(&B).unwrap().lamports = 210;
        assert!(validate_builtin_changes(&metas, &before, &after, &CALLER).is_ok());
        after.get_mut(&B).unwrap().lamports = 211;
        instruction_error(
            validate_builtin_changes(&metas, &before, &after, &CALLER),
            InstructionError::UnbalancedInstruction,
        );
        instruction_error(
            validate_builtin_changes(&metas, &HashMap::new(), &after, &CALLER),
            InstructionError::MissingAccount,
        );
        instruction_error(
            validate_builtin_changes(&metas, &before, &HashMap::new(), &CALLER),
            InstructionError::MissingAccount,
        );
    }

    /// sync_from_vm filters unreferenced accounts, syncs duplicates once, and
    /// stages updates only after every check passes.
    #[test]
    fn sync_from_vm_filters_and_stages() {
        let mut f = Fixture::new();
        let infos = f.infos();
        let original = f.handler.account_state.clone();
        f.memory.write_u64(f.record(0) + 72, 90).unwrap();
        f.memory.write_u64(f.record(1) + 72, 210).unwrap();
        let mut state = original.clone();
        instruction_error(
            sync_from_vm(
                &f.memory,
                &f.handler.accounts_metadata,
                Some(&infos),
                &mut state,
                &CALLER,
            ),
            InstructionError::UnbalancedInstruction,
        );
        assert_eq!(state, original);
        f.memory.write_bytes(f.record(0) + 88, b"new").unwrap();
        let mut validation_state = original.clone();
        f.handler.accounts_metadata[1].is_writable = false;
        instruction_error(
            sync_from_vm(
                &f.memory,
                &f.handler.accounts_metadata,
                None,
                &mut validation_state,
                &CALLER,
            ),
            InstructionError::ReadonlyLamportChange,
        );
        f.handler.accounts_metadata[1].is_writable = true;
        sync_from_vm(
            &f.memory,
            &f.handler.accounts_metadata,
            None,
            &mut state,
            &CALLER,
        )
        .unwrap();
        assert_eq!(state[&A].lamports, 90);
        assert_eq!(state[&A].data, b"new");
        let mut state = original.clone();
        f.memory.write_u64(f.record(1) + 80, 10_245).unwrap();
        instruction_error(
            sync_from_vm(
                &f.memory,
                &f.handler.accounts_metadata,
                None,
                &mut state,
                &CALLER,
            ),
            InstructionError::InvalidRealloc,
        );
        let mut empty = HashMap::new();
        instruction_error(
            sync_from_vm(
                &f.memory,
                &f.handler.accounts_metadata,
                None,
                &mut empty,
                &CALLER,
            ),
            InstructionError::MissingAccount,
        );
        assert!(
            sync_from_vm(
                &f.memory,
                &f.handler.accounts_metadata,
                Some(&[]),
                &mut empty,
                &CALLER
            )
            .is_ok()
        );
        // Duplicate metadata records are synchronized once.
        let f = Fixture::with(
            vec![
                AccountMeta::new(A, false),
                AccountMeta::new(A, false),
                AccountMeta::new_readonly(CALLEE, false),
            ],
            HashMap::from([
                (A, account(CALLER, 1, b"abc")),
                (CALLEE, program_account(bpf_loader::ID)),
            ]),
        );
        let mut state = f.handler.account_state.clone();
        sync_from_vm(
            &f.memory,
            &f.handler.accounts_metadata,
            None,
            &mut state,
            &CALLER,
        )
        .unwrap();
        assert_eq!(state[&A].data, b"abc");
    }

    /// sync_to_caller writes staged updates back to the caller input, zero-fills
    /// grown data, and rejects every error path.
    #[test]
    fn sync_to_caller_writes_and_errors() {
        let mut f = Fixture::new();
        let infos = f.infos();
        let mut state = f.handler.account_state.clone();
        state.get_mut(&A).unwrap().lamports = 77;
        state.get_mut(&A).unwrap().owner = CALLEE;
        state.get_mut(&A).unwrap().data = b"z".to_vec();
        sync_to_caller(
            &mut f.memory,
            &infos,
            &f.handler.accounts_metadata,
            &state,
            &f.handler.log_collector,
        )
        .unwrap();
        let record = f.record(0);
        assert_eq!(f.memory.read_u64(record + 72).unwrap(), 77);
        assert_eq!(f.memory.read_u64(record + 80).unwrap(), 1);
        assert_eq!(f.memory.read_bytes(record + 88, 3).unwrap(), b"z\0\0");
        state.get_mut(&A).unwrap().data.resize(10_243, 8);
        sync_to_caller(
            &mut f.memory,
            &infos,
            &f.handler.accounts_metadata,
            &state,
            &f.handler.log_collector,
        )
        .unwrap();
        assert_eq!(f.memory.read_u64(record + 80).unwrap(), 10_243);
        state.get_mut(&A).unwrap().data.push(9);
        instruction_error(
            sync_to_caller(
                &mut f.memory,
                &infos,
                &f.handler.accounts_metadata,
                &state,
                &f.handler.log_collector,
            ),
            InstructionError::InvalidRealloc,
        );
        assert_eq!(
            *f.handler.log_collector.borrow(),
            ["Account data size realloc limited to 10240 in inner instructions"]
        );
        let mut f = Fixture::new();
        f.instruction(CALLEE, &[(0, 0, 0)], &[]);
        let infos = f.infos();
        let before = f.memory.input.clone();
        assert!(
            sync_to_caller(
                &mut f.memory,
                &infos,
                &[],
                &HashMap::new(),
                &f.handler.log_collector
            )
            .is_ok()
        );
        assert_eq!(f.memory.input, before);
        let mut f = Fixture::new();
        let infos = f.infos();
        instruction_error(
            sync_to_caller(
                &mut f.memory,
                &infos,
                &f.handler.accounts_metadata,
                &HashMap::new(),
                &f.handler.log_collector,
            ),
            InstructionError::MissingAccount,
        );
        instruction_error(
            sync_to_caller(
                &mut f.memory,
                &infos,
                &[],
                &HashMap::new(),
                &f.handler.log_collector,
            ),
            InstructionError::MissingAccount,
        );
        for field in [0_usize, 3] {
            let mut f = Fixture::new();
            let mut infos = f.infos();
            let mut state = f.handler.account_state.clone();
            state.get_mut(&A).unwrap().data = b"longer".to_vec();
            if field == 0 {
                infos[0].lamports_addr = u64::MAX;
            } else {
                infos[0].vm_data_len_addr = u64::MAX;
            }
            assert!(matches!(
                sync_to_caller(
                    &mut f.memory,
                    &infos,
                    &f.handler.accounts_metadata,
                    &state,
                    &f.handler.log_collector
                ),
                Err(SbpfVmError::MemoryOutOfBounds(..))
            ));
        }
    }
}
