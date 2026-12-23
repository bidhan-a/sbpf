use {
    crate::{
        config::{ExecutionCost, RuntimeConfig, SysvarContext},
        cpi,
        elf::load_elf,
        errors::{RuntimeError, RuntimeResult},
        serialize,
        syscalls::RuntimeSyscallHandler,
    },
    base64::{Engine, engine::general_purpose::STANDARD as BASE64},
    sbpf_common::{execute::Vm, instruction::Instruction},
    sbpf_vm::{
        compute::ComputeMeter,
        memory::Memory,
        vm::{CallFrame, SbpfVm, SbpfVmConfig},
    },
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction as SolanaInstruction},
    std::{cell::RefCell, collections::HashMap, rc::Rc},
};

pub type LogCollector = Rc<RefCell<Vec<String>>>;

pub enum ElfSource {
    Path(String),
    Bytes(Vec<u8>),
}

impl From<&str> for ElfSource {
    fn from(path: &str) -> Self {
        ElfSource::Path(path.to_string())
    }
}

impl From<&[u8]> for ElfSource {
    fn from(bytes: &[u8]) -> Self {
        ElfSource::Bytes(bytes.to_vec())
    }
}

impl From<Vec<u8>> for ElfSource {
    fn from(bytes: Vec<u8>) -> Self {
        ElfSource::Bytes(bytes)
    }
}

pub struct ExecutionResult {
    pub exit_code: Option<u64>,
    pub compute_units_consumed: u64,
    pub logs: Vec<String>,
}

pub struct Runtime {
    program_id: Address,
    instructions: Vec<Instruction>,
    rodata: Vec<u8>,
    entrypoint: usize,
    programs: HashMap<Address, Vec<u8>>,
    config: RuntimeConfig,
    sysvars: SysvarContext,
    vm: Option<SbpfVm<RuntimeSyscallHandler>>,
    accounts: HashMap<Address, Account>,
    account_metas: Vec<AccountMeta>,
    pre_lens: Vec<usize>, // original account data lengths at serialization
    log_collector: LogCollector,
}

impl Runtime {
    pub fn new(
        program_id: Address,
        elf: impl Into<ElfSource>,
        config: RuntimeConfig,
    ) -> RuntimeResult<Self> {
        let elf_bytes = match elf.into() {
            ElfSource::Path(path) => std::fs::read(&path)?,
            ElfSource::Bytes(bytes) => bytes,
        };

        let (instructions, rodata, entrypoint) = load_elf(&elf_bytes)?;

        Ok(Self {
            program_id,
            instructions,
            rodata,
            entrypoint,
            programs: HashMap::new(),
            config,
            sysvars: SysvarContext::default(),
            vm: None,
            accounts: HashMap::new(),
            account_metas: Vec::new(),
            pre_lens: Vec::new(),
            log_collector: Rc::new(RefCell::new(Vec::new())),
        })
    }

    pub fn add_program(&mut self, program_id: &Address, elf: impl Into<ElfSource>) {
        let elf_bytes = match elf.into() {
            ElfSource::Path(path) => std::fs::read(&path).expect("Failed to read ELF"),
            ElfSource::Bytes(bytes) => bytes,
        };
        self.programs.insert(*program_id, elf_bytes);
    }

    fn setup_vm(
        &mut self,
        instruction: &SolanaInstruction,
        accounts: &[(Address, Account)],
    ) -> RuntimeResult<()> {
        // Setup accounts (merge with existing account state).
        for (address, account) in accounts.iter() {
            self.accounts
                .entry(*address)
                .or_insert_with(|| account.clone());
        }
        self.account_metas = serialize::effective_account_metas(&instruction.accounts);

        let serialized = serialize::serialize_parameters_with_metadata(
            &self.accounts,
            &self.account_metas,
            &instruction.data,
            &self.program_id,
        )?;

        let vm_config = SbpfVmConfig {
            compute_unit_limit: self.config.compute_budget,
            max_call_depth: self.config.max_call_depth,
            heap_size: self.config.heap_size,
        };

        let mut handler = RuntimeSyscallHandler::new(
            ExecutionCost::default(),
            self.program_id,
            self.sysvars.clone(),
            self.log_collector.clone(),
        );
        handler.accounts_metadata = serialized.accounts_metadata;
        handler.account_state = self.accounts.clone();
        handler.instruction_index = crate::syscalls::sibling::record_instruction(
            &handler.instruction_trace,
            None,
            1,
            self.program_id,
            &instruction.data,
            &self.account_metas,
        );

        let mut vm = SbpfVm::new_with_config(
            self.instructions.clone(),
            serialized.input,
            self.rodata.clone(),
            handler,
            vm_config,
        );
        vm.compute_meter = ComputeMeter::new(self.config.compute_budget);
        vm.set_entrypoint(self.entrypoint);
        vm.registers[2] = Memory::INPUT_START + serialized.instruction_data_offset as u64;

        self.pre_lens = serialized.pre_lens;
        self.vm = Some(vm);
        Ok(())
    }

    fn sync_accounts(&mut self) -> RuntimeResult<()> {
        if let Some(ref vm) = self.vm {
            serialize::deserialize_parameters(
                &mut self.accounts,
                &self.account_metas,
                &vm.memory.input,
                &self.pre_lens,
                &self.program_id,
            )?;
        }
        Ok(())
    }

    pub fn run(
        &mut self,
        instruction: &SolanaInstruction,
        accounts: &[(Address, Account)],
    ) -> RuntimeResult<ExecutionResult> {
        self.log_collector.borrow_mut().clear();
        self.setup_vm(instruction, accounts)?;

        // Get pre-execution lamports from the account state.
        let pre_lamports: HashMap<Address, u64> = self
            .account_metas
            .iter()
            .filter_map(|meta| {
                self.accounts
                    .get(&meta.pubkey)
                    .map(|a| (meta.pubkey, a.lamports))
            })
            .collect();

        self.log_collector
            .borrow_mut()
            .push(format!("Program {} invoke [1]", self.program_id));

        loop {
            let vm = self.vm.as_mut().unwrap();
            if let Err(e) = vm.step() {
                self.log_collector
                    .borrow_mut()
                    .push(format!("Program failed: {}", e));
                return Err(e.into());
            }

            if let Some(request) = vm.syscall_handler.pending_cpi.take() {
                if let Err(e) = self.handle_cpi(request) {
                    self.log_collector
                        .borrow_mut()
                        .push(format!("Program failed: {}", e));
                    return Err(e);
                }
                continue;
            }

            if vm.halted {
                break;
            }
        }

        self.sync_accounts()?;

        // Verify total lamport balance is conserved across all instruction accounts.
        let pre_total: u64 = pre_lamports.values().sum();
        let post_total: u64 = pre_lamports
            .keys()
            .filter_map(|pk| self.accounts.get(pk))
            .map(|a| a.lamports)
            .sum();
        if pre_total != post_total {
            return Err(RuntimeError::UnbalancedInstruction(pre_total, post_total));
        }

        let vm = self.vm.as_ref().unwrap();
        let consumed = vm.compute_meter.get_consumed();
        let exit_code = vm.exit_code;

        if let Some(ref return_data) = vm.syscall_handler.return_data
            && !return_data.1.is_empty()
        {
            self.log_collector.borrow_mut().push(format!(
                "Program return: {} {}",
                return_data.0,
                BASE64.encode(&return_data.1)
            ));
        }

        self.log_collector.borrow_mut().push(format!(
            "Program {} consumed {} of {} compute units",
            self.program_id, consumed, self.config.compute_budget
        ));

        if exit_code.unwrap_or(0) == 0 {
            self.log_collector
                .borrow_mut()
                .push(format!("Program {} success", self.program_id));
        } else {
            self.log_collector.borrow_mut().push(format!(
                "Program {} failed: exit code {}",
                self.program_id,
                exit_code.unwrap_or(0)
            ));
        }

        let logs = self.log_collector.borrow().clone();

        Ok(ExecutionResult {
            exit_code,
            compute_units_consumed: consumed,
            logs,
        })
    }

    pub fn prepare(
        &mut self,
        instruction: &SolanaInstruction,
        accounts: &[(Address, Account)],
    ) -> RuntimeResult<()> {
        self.log_collector.borrow_mut().clear();
        self.setup_vm(instruction, accounts)?;
        self.log_collector
            .borrow_mut()
            .push(format!("Program {} invoke [1]", self.program_id));
        Ok(())
    }

    pub fn step(&mut self) -> RuntimeResult<()> {
        let vm = self.vm.as_mut().ok_or(RuntimeError::VmNotPrepared)?;
        if vm.halted {
            return Ok(());
        }
        if let Err(e) = vm.step() {
            self.log_collector
                .borrow_mut()
                .push(format!("Program failed: {}", e));
            return Err(e.into());
        }

        if let Some(request) = vm.syscall_handler.pending_cpi.take()
            && let Err(e) = self.handle_cpi(request)
        {
            self.log_collector
                .borrow_mut()
                .push(format!("Program failed: {}", e));
            return Err(e);
        }

        let vm_ref = self.vm.as_ref().unwrap();
        if vm_ref.halted {
            self.sync_accounts()?;

            let vm = self.vm.as_ref().unwrap();
            let consumed = vm.compute_meter.get_consumed();
            let exit_code = vm.exit_code;

            if let Some(ref return_data) = vm.syscall_handler.return_data
                && !return_data.1.is_empty()
            {
                self.log_collector.borrow_mut().push(format!(
                    "Program return: {} {}",
                    return_data.0,
                    BASE64.encode(&return_data.1)
                ));
            }

            self.log_collector.borrow_mut().push(format!(
                "Program {} consumed {} of {} compute units",
                self.program_id, consumed, self.config.compute_budget
            ));

            if exit_code.unwrap_or(0) == 0 {
                self.log_collector
                    .borrow_mut()
                    .push(format!("Program {} success", self.program_id));
            } else {
                self.log_collector.borrow_mut().push(format!(
                    "Program {} failed: exit code {}",
                    self.program_id,
                    exit_code.unwrap_or(0)
                ));
            }
        }

        Ok(())
    }

    fn handle_cpi(&mut self, request: cpi::request::CpiRequest) -> RuntimeResult<()> {
        let is_v2 = std::mem::take(&mut self.vm.as_mut().unwrap().syscall_handler.pending_cpi_v2);
        let vm = self.vm.as_ref().unwrap();
        let compute_remaining = self.config.compute_budget - vm.compute_meter.get_consumed();

        // Sync latest account state from caller VM memory into account store.
        if is_v2 {
            cpi::v2::sync_from_vm(
                &vm.memory,
                &vm.syscall_handler.accounts_metadata,
                Some(&request.caller_accounts),
                &mut self.accounts,
                &self.program_id,
            )?;
        } else {
            cpi::sync::sync_from_caller(&vm.memory, &request.caller_accounts, &mut self.accounts)?;
        }

        let caller_accounts = request.caller_accounts;
        let cpi_request = cpi::request::CpiRequest {
            program_id: request.program_id,
            accounts: request.accounts,
            data: request.data,
            caller_accounts: Vec::new(),
            signers: request.signers,
        };

        let mut ctx = cpi::CpiContext {
            request: cpi_request,
            programs: &self.programs,
            accounts: &mut self.accounts,
            config: &self.config,
            sysvars: &self.sysvars,
            compute_remaining,
            cpi_depth: 1,
            caller_account_metas: &self.account_metas,
            log_collector: &self.log_collector,
        };

        let trace = vm.syscall_handler.instruction_trace.clone();
        let current = vm.syscall_handler.instruction_index;
        let output = cpi::execute_cpi_with_trace(&mut ctx, &trace, Some(current), is_v2)?;

        let vm = self.vm.as_mut().unwrap();
        vm.compute_meter.consume(output.compute_consumed)?;
        vm.syscall_handler.return_data = output.return_data;

        if output.exit_code != 0 {
            return Err(RuntimeError::VmError(
                sbpf_vm::errors::SbpfVmError::SyscallError(format!(
                    "CPI callee returned error: {}",
                    output.exit_code
                )),
            ));
        }

        // Sync updated accounts back to caller VM memory.
        let vm = self.vm.as_mut().unwrap();
        if is_v2 {
            cpi::v2::sync_to_caller(
                &mut vm.memory,
                &caller_accounts,
                &vm.syscall_handler.accounts_metadata,
                &self.accounts,
                &self.log_collector,
            )?;
        } else {
            cpi::sync::sync_to_caller(&mut vm.memory, &caller_accounts, &self.accounts)?;
        }
        vm.syscall_handler.account_state = self.accounts.clone();

        Ok(())
    }

    pub fn get_pc(&self) -> usize {
        self.vm.as_ref().map(|vm| vm.pc).unwrap_or(0)
    }

    pub fn get_registers(&self) -> Option<&[u64; 11]> {
        self.vm.as_ref().map(|vm| &vm.registers)
    }

    pub fn current_program_id(&self) -> &Address {
        &self.program_id
    }

    pub fn is_halted(&self) -> bool {
        self.vm.as_ref().map(|vm| vm.halted).unwrap_or(false)
    }

    pub fn exit_code(&self) -> Option<u64> {
        self.vm.as_ref().and_then(|vm| vm.exit_code)
    }

    pub fn compute_units_consumed(&self) -> u64 {
        self.vm
            .as_ref()
            .map(|vm| vm.compute_meter.get_consumed())
            .unwrap_or(0)
    }

    pub fn get_account(&self, pubkey: &Address) -> Option<Account> {
        self.accounts.get(pubkey).cloned()
    }

    pub fn get_accounts(&self) -> &HashMap<Address, Account> {
        &self.accounts
    }

    pub fn get_register(&self, idx: usize) -> Option<u64> {
        self.vm
            .as_ref()
            .and_then(|vm| vm.registers.get(idx).copied())
    }

    pub fn set_register(&mut self, idx: usize, value: u64) -> RuntimeResult<()> {
        let vm = self.vm.as_mut().ok_or(RuntimeError::VmNotPrepared)?;
        if idx >= vm.registers.len() {
            return Err(RuntimeError::RegisterOutOfRange(idx));
        }
        vm.set_register(idx, value);
        Ok(())
    }

    pub fn read_memory(&self, addr: u64, size: usize) -> Option<Vec<u8>> {
        self.vm
            .as_ref()
            .and_then(|vm| vm.memory.read_bytes(addr, size).ok().map(|s| s.to_vec()))
    }

    pub fn get_instruction(&self) -> Option<&Instruction> {
        let vm = self.vm.as_ref()?;
        vm.program.get(vm.pc)
    }

    pub fn get_program(&self) -> &[Instruction] {
        &self.instructions
    }

    pub fn get_call_stack(&self) -> Option<&[CallFrame]> {
        self.vm.as_ref().map(|vm| vm.call_stack.as_slice())
    }

    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    pub fn sysvars(&self) -> &SysvarContext {
        &self.sysvars
    }

    pub fn sysvars_mut(&mut self) -> &mut SysvarContext {
        &mut self.sysvars
    }

    pub fn log_collector(&self) -> &LogCollector {
        &self.log_collector
    }

    pub fn drain_logs(&self) -> Vec<String> {
        self.log_collector.borrow_mut().drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::test_utils::{
            account, address, assemble, instruction, invoke_signed_v2, program_account,
            record_offsets,
        },
        either::Either,
        solana_instruction_error::InstructionError,
        solana_sdk_ids::{bpf_loader, native_loader, system_program},
        std::path::PathBuf,
    };

    const PROGRAM_ID: Address =
        Address::from_str_const("22222222222222222222222222222222222222222222");

    fn escrow_elf_path() -> String {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/libupstream_pinocchio_escrow.so")
            .to_str()
            .unwrap()
            .to_string()
    }

    fn new_runtime() -> Runtime {
        Runtime::new(
            PROGRAM_ID,
            escrow_elf_path().as_str(),
            RuntimeConfig::default(),
        )
        .unwrap()
    }

    fn empty_instruction() -> SolanaInstruction {
        SolanaInstruction {
            program_id: PROGRAM_ID,
            accounts: Vec::new(),
            data: Vec::new(),
        }
    }

    /// System-transfer CPI through both public paths (run, prepare+step): balances,
    /// caller memory, and trace stay in sync and reset between runs.
    #[test]
    fn v2_builtin_transfer_sync() {
        let caller = address(200);
        let from = address(1);
        let to = address(2);
        let metas = [
            AccountMeta::new(from, true),
            AccountMeta::new(to, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ];
        let initial = [
            (from, account(system_program::ID, 100, &[])),
            (to, account(system_program::ID, 10, &[])),
            (system_program::ID, program_account(native_loader::ID)),
        ];
        let offsets = record_offsets(&initial, &metas);
        let data = wincode::serialize(
            &solana_system_interface::instruction::SystemInstruction::Transfer { lamports: 7 },
        )
        .unwrap();
        let body = format!(
            r#"
            mov64 r6, r1
            {}
            ldxdw r7, [r6+{}]
            lddw r0, 0
            exit
            "#,
            invoke_signed_v2(offsets[2] + 8, &[(0, true, true), (1, true, false)], &data),
            offsets[0] + 72
        );
        let mut runtime = Runtime::new(caller, assemble(&body), RuntimeConfig::default()).unwrap();
        let ix = instruction(caller, &metas, b"top");
        for run in 1..=2 {
            let output = runtime.run(&ix, &initial).unwrap();
            assert_eq!(output.exit_code, Some(0));
            assert_eq!(runtime.get_account(&from).unwrap().lamports, 100 - 7 * run);
            assert_eq!(runtime.get_account(&to).unwrap().lamports, 10 + 7 * run);
            assert_eq!(runtime.get_register(7), Some(100 - 7 * run));
            let handler = &runtime.vm.as_ref().unwrap().syscall_handler;
            assert!(!handler.pending_cpi_v2 && handler.pending_cpi.is_none());
            let trace = handler.instruction_trace.borrow();
            assert_eq!(trace.len(), 2);
            assert_eq!(trace[0].data, b"top");
            assert_eq!(trace[1].parent, Some(0));
            assert_eq!(handler.account_state[&from].lamports, 100 - 7 * run);
        }
        runtime.prepare(&ix, &[]).unwrap();
        assert_eq!(
            runtime
                .vm
                .as_ref()
                .unwrap()
                .syscall_handler
                .instruction_trace
                .borrow()
                .len(),
            1
        );
        let mut steps = 0;
        while !runtime.is_halted() {
            runtime.step().unwrap();
            steps += 1;
            assert!(steps < 500);
        }
        assert_eq!(runtime.exit_code(), Some(0));
        assert_eq!(runtime.get_account(&from).unwrap().lamports, 79);
        assert_eq!(runtime.get_account(&to).unwrap().lamports, 31);
        let handler = &runtime.vm.as_ref().unwrap().syscall_handler;
        assert!(!handler.pending_cpi_v2 && handler.pending_cpi.is_none());
        assert_eq!(handler.instruction_trace.borrow().len(), 2);
        let logs = runtime.log_collector.borrow().clone();
        runtime.step().unwrap();
        assert_eq!(*runtime.log_collector.borrow(), logs);
    }

    /// Two calls to the same ELF callee: the caller observes each of the callee's
    /// account writes and gets fresh return data after each call.
    #[test]
    fn v2_repeated_elf_calls_refresh_state() {
        let caller = address(200);
        let callee = address(201);
        let key = address(1);
        let metas = [
            AccountMeta::new(key, false),
            AccountMeta::new_readonly(callee, false),
        ];
        let initial = [
            (key, account(callee, 100, b"a")),
            (callee, program_account(bpf_loader::ID)),
        ];
        let records = record_offsets(&initial, &metas);
        let data_offset = records[0] + 88;
        let call = invoke_signed_v2(records[1] + 8, &[(0, true, false)], b"inc");
        let caller_body = format!(
            r#"
            mov64 r6, r1
            {call}
            ldxb r7, [r6+{data_offset}]
            {call}
            ldxb r8, [r6+{data_offset}]
            lddw r0, 0
            exit
            "#
        );
        let callee_body = format!(
            r#"
            mov64 r6, r1
            ldxb r2, [r6+{data_offset}]
            add64 r2, 1
            stxb [r6+{data_offset}], r2
            mov64 r1, r6
            add64 r1, {data_offset}
            lddw r2, 1
            call sol_set_return_data
            lddw r0, 0
            exit
            "#
        );
        let bytes = assemble(&caller_body);
        let (decoded, _, _) = load_elf(&bytes).unwrap();
        let calls: Vec<_> = decoded
            .iter()
            .filter_map(|ix| match &ix.imm {
                Some(Either::Left(name)) => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(calls, ["sol_invoke_signed_v2"; 2]);
        let mut runtime = Runtime::new(caller, bytes, RuntimeConfig::default()).unwrap();
        runtime.add_program(&callee, assemble(&callee_body));
        let output = runtime
            .run(&instruction(caller, &metas, &[]), &initial)
            .unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(
            (runtime.get_register(7), runtime.get_register(8)),
            (Some(98), Some(99))
        );
        assert_eq!(runtime.get_account(&key).unwrap().data, b"c");
        let handler = &runtime.vm.as_ref().unwrap().syscall_handler;
        assert_eq!(handler.return_data, Some((callee, b"c".to_vec())));
        assert_eq!(handler.account_state[&key].data, b"c");
        {
            let trace = handler.instruction_trace.borrow();
            assert_eq!(trace.len(), 3);
            for record in &trace[1..] {
                assert_eq!(
                    (record.program_id, record.parent, record.stack_height),
                    (callee, Some(0), 2)
                );
                assert_eq!(record.data, b"inc");
            }
        }
        assert!(!handler.pending_cpi_v2 && handler.pending_cpi.is_none());
        assert!(
            output
                .logs
                .iter()
                .any(|l| l == &format!("Program return: {callee} Yw=="))
        );
        runtime
            .prepare(&instruction(caller, &metas, &[]), &[])
            .unwrap();
        let mut steps = 0;
        while !runtime.is_halted() {
            runtime.step().unwrap();
            steps += 1;
            assert!(steps < 500);
        }
        assert_eq!(runtime.get_account(&key).unwrap().data, b"e");
        assert!(
            runtime
                .log_collector
                .borrow()
                .iter()
                .any(|l| l == &format!("Program return: {callee} ZQ=="))
        );
    }

    /// root->middle->leaf chain: the leaf reads the real stack height and
    /// epoch-stake sysvar, return data flows back up, and all four frames are
    /// traced with correct parent/height.
    #[test]
    fn v2_nested_elf_chain() {
        let root = address(200);
        let middle = address(201);
        let leaf = address(202);
        let key = address(1);
        let vote = address(9);
        let initial = [
            (key, account(leaf, 100, &[0; 32])),
            (middle, program_account(bpf_loader::ID)),
            (leaf, program_account(bpf_loader::ID)),
            (vote, account(root, 1, &[])),
        ];
        let metas = [
            AccountMeta::new(key, false),
            AccountMeta::new_readonly(middle, false),
            AccountMeta::new_readonly(leaf, false),
            AccountMeta::new_readonly(vote, false),
        ];
        let root_offsets = record_offsets(&initial, &metas);
        let middle_metas = [metas[0].clone(), metas[2].clone(), metas[3].clone()];
        let mid_offsets = record_offsets(&initial, &middle_metas);
        let leaf_metas = [metas[0].clone(), metas[3].clone()];
        let leaf_offsets = record_offsets(&initial, &leaf_metas);
        let root_body = format!(
            r#"
            mov64 r6, r1
            {}
            lddw r0, 0
            exit
            "#,
            invoke_signed_v2(
                root_offsets[1] + 8,
                &[(0, true, false), (2, false, false), (3, false, false)],
                &[]
            )
        );
        let mid_call = invoke_signed_v2(
            mid_offsets[1] + 8,
            &[(0, true, false), (2, false, false)],
            &[],
        );
        let mid_body = format!(
            r#"
            mov64 r6, r1
            {mid_call}
            ldxdw r7, [r6+96]
            jne r7, 3, bad
            {mid_call}
            lddw r0, 0
            exit
            bad:
            lddw r0, 77
            exit
            "#
        );
        let leaf_body = format!(
            r#"
            mov64 r6, r1
            call sol_get_stack_height
            stxdw [r6+96], r0
            lddw r1, 0
            call sol_get_epoch_stake
            stxdw [r6+104], r0
            mov64 r1, r6
            add64 r1, {}
            call sol_get_epoch_stake
            stxdw [r6+112], r0
            mov64 r1, r6
            add64 r1, 96
            lddw r2, 24
            call sol_set_return_data
            lddw r0, 0
            exit
            "#,
            leaf_offsets[1] + 8
        );
        let mut runtime =
            Runtime::new(root, assemble(&root_body), RuntimeConfig::default()).unwrap();
        runtime.add_program(&middle, assemble(&mid_body));
        runtime.add_program(&leaf, assemble(&leaf_body));
        runtime.sysvars_mut().epoch_stake.total_active_stake = 123_456;
        runtime
            .sysvars_mut()
            .epoch_stake
            .vote_account_stakes
            .insert(vote, 987);
        let output = runtime
            .run(&instruction(root, &metas, &[]), &initial)
            .unwrap();
        assert_eq!(output.exit_code, Some(0));
        let expected = [
            3_u64.to_le_bytes(),
            123_456_u64.to_le_bytes(),
            987_u64.to_le_bytes(),
        ]
        .concat();
        assert_eq!(&runtime.get_account(&key).unwrap().data[..24], expected);
        assert_eq!(
            runtime.vm.as_ref().unwrap().syscall_handler.return_data,
            Some((leaf, expected))
        );
        let handler = &runtime.vm.as_ref().unwrap().syscall_handler;
        let trace = handler.instruction_trace.borrow();
        assert_eq!(trace.len(), 4);
        assert_eq!(
            trace.iter().map(|r| r.stack_height).collect::<Vec<_>>(),
            [1, 2, 3, 3]
        );
        assert_eq!(
            trace.iter().map(|r| r.parent).collect::<Vec<_>>(),
            [None, Some(0), Some(1), Some(1)]
        );
    }

    /// sol_get_processed_sibling_instruction returns the preceding sibling's real
    /// trace record (a builtin at height 3, an ELF at height 2 excluding its
    /// descendants).
    #[test]
    fn v2_sibling_query_copies_trace_record() {
        let root = address(200);
        let middle = address(201);
        let sibling = address(202);
        let from = address(1);
        let to = address(2);
        let initial = [
            (from, account(system_program::ID, 100, &[])),
            (to, account(system_program::ID, 10, &[])),
            (middle, program_account(bpf_loader::ID)),
            (sibling, program_account(bpf_loader::ID)),
            (system_program::ID, program_account(native_loader::ID)),
        ];
        let metas = [
            AccountMeta::new(from, true),
            AccountMeta::new(to, false),
            AccountMeta::new_readonly(middle, false),
            AccountMeta::new_readonly(sibling, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ];
        let offsets = record_offsets(&initial, &metas);
        let mid_metas = [
            metas[0].clone(),
            metas[1].clone(),
            metas[4].clone(),
            metas[3].clone(),
        ];
        let mid_offsets = record_offsets(&initial, &mid_metas);
        let data = wincode::serialize(
            &solana_system_interface::instruction::SystemInstruction::Transfer { lamports: 7 },
        )
        .unwrap();
        let builtin = invoke_signed_v2(
            mid_offsets[2] + 8,
            &[(0, true, true), (1, true, false)],
            &data,
        );
        let nested_elf = invoke_signed_v2(mid_offsets[3] + 8, &[(0, false, false)], b"descendant");
        let mid_body = format!(
            r#"
            mov64 r6, r1
            {builtin}
            ldxdw r7, [r6+80]
            jne r7, 93, bad
            {nested_elf}
            mov64 r1, r10
            sub64 r1, 1536
            mov64 r2, 264
            mov64 r3, r10
            sub64 r3, 1240
            call sol_get_return_data
            jne r0, 264, bad
            ldxdw r7, [r1+0]
            jne r7, 12, bad
            ldxdw r7, [r1+8]
            jne r7, 2, bad
            ldxdw r7, [r1+32]
            jne r7, 0, bad
            ldxdw r7, [r1+40]
            jne r7, 0, bad
            ldxdw r7, [r1+48]
            jne r7, 0, bad
            ldxdw r7, [r1+56]
            jne r7, 0, bad
            ldxw r7, [r1+64]
            jne r7, 2, bad
            ldxdw r7, [r1+68]
            jne r7, 7, bad
            ldxb r7, [r1+160]
            jne r7, 1, bad
            ldxb r7, [r1+161]
            jne r7, 1, bad
            lddw r0, 0
            exit
            bad:
            lddw r0, 77
            exit
            "#
        );
        let middle_call = invoke_signed_v2(
            offsets[2] + 8,
            &[
                (0, true, true),
                (1, true, false),
                (4, false, false),
                (3, false, false),
            ],
            b"middle",
        );
        // Query sibling within the current frame, never descendants of that sibling.
        // Store 0/0 counts first; probe returns actual lengths, then copy the record.
        let query = r#"
        lddw r1, 0
        mov64 r2, r10
        sub64 r2, 1024
        lddw r3, 0
        stxdw [r2+0], r3
        stxdw [r2+8], r3
        lddw r3, 0xffffffffffffffff
        lddw r4, 0xffffffffffffffff
        lddw r5, 0xffffffffffffffff
        call sol_get_processed_sibling_instruction
        mov64 r3, r10
        sub64 r3, 992
        mov64 r4, r10
        sub64 r4, 960
        mov64 r5, r10
        sub64 r5, 896
        call sol_get_processed_sibling_instruction
        mov64 r1, r10
        sub64 r1, 1024
        mov64 r2, 264
        call sol_set_return_data
        lddw r0, 0
        exit
        "#;
        let query_metas = [(0, false, false)];
        let query_call = invoke_signed_v2(offsets[3] + 8, &query_metas, b"query");
        let body = format!(
            r#"
            mov64 r6, r1
            {middle_call}
            {query_call}
            lddw r0, 0
            exit
            "#
        );
        let mut runtime = Runtime::new(root, assemble(&body), RuntimeConfig::default()).unwrap();
        runtime.add_program(&middle, assemble(&mid_body));
        // At height 3 this sees the preceding builtin; at height 2 it sees
        // the preceding ELF, excluding both of that ELF's descendants.
        let leaf_body = query;
        runtime.add_program(&sibling, assemble(leaf_body));
        let output = runtime
            .run(&instruction(root, &metas, &[]), &initial)
            .unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(
            (
                runtime.get_account(&from).unwrap().lamports,
                runtime.get_account(&to).unwrap().lamports
            ),
            (93, 17)
        );
        let handler = &runtime.vm.as_ref().unwrap().syscall_handler;
        let records = handler.instruction_trace.borrow();
        assert_eq!(records.len(), 5);
        assert_eq!(
            records.iter().map(|r| r.parent).collect::<Vec<_>>(),
            [None, Some(0), Some(1), Some(1), Some(0)]
        );
        let returned = &handler.return_data.as_ref().unwrap().1;
        let trace: Vec<_> = records
            .iter()
            .map(|r| (r.program_id, r.data.clone()))
            .collect();
        assert_eq!(
            returned.len(),
            264,
            "return program: {}, trace: {trace:?}",
            handler.return_data.as_ref().unwrap().0
        );
        assert_eq!(u64::from_le_bytes(returned[..8].try_into().unwrap()), 6);
        assert_eq!(u64::from_le_bytes(returned[8..16].try_into().unwrap()), 4);
        assert_eq!(&returned[32..64], middle.as_ref());
        assert_eq!(&returned[64..70], b"middle");
        for (i, meta) in records[1].accounts.iter().enumerate() {
            let off = 128 + i * 34;
            assert_eq!(&returned[off..off + 32], meta.pubkey.as_ref());
            assert_eq!(
                &returned[off + 32..off + 34],
                &[u8::from(meta.is_signer), u8::from(meta.is_writable)]
            );
        }
    }

    /// Every callee failure mode (nonzero exit, memory trap, privilege escalation,
    /// invalid realloc, removed program) propagates via run() and prepare+step,
    /// with lamports conserved.
    #[test]
    fn v2_cpi_failure_modes() {
        let root = address(200);
        let callee = address(201);
        let key = address(1);
        for case in 0..7 {
            let metas = [
                AccountMeta::new(key, false),
                AccountMeta::new_readonly(callee, false),
            ];
            let initial = [
                (key, account(callee, 100, b"abc")),
                (callee, program_account(bpf_loader::ID)),
            ];
            let offsets = record_offsets(&initial, &metas);
            let mut call = invoke_signed_v2(offsets[1] + 8, &[(0, true, false)], &[]);
            if case == 3 {
                call = invoke_signed_v2(offsets[1] + 8, &[(0, true, true)], &[]);
            }
            let prefix = if case == 4 {
                "lddw r2, 10244\nstxdw [r6+88], r2\n"
            } else {
                ""
            };
            let caller = format!(
                r#"
                mov64 r6, r1
                {prefix}
                {call}
                lddw r0, 0
                exit
                "#
            );
            let callee_body = match case {
                0 => "lddw r0, 7\nexit",
                1 => "lddw r1, 0xffffffffffffffff\nldxdw r0, [r1+0]\nexit",
                2 => "lddw r2, 101\nstxdw [r1+80], r2\nlddw r0, 0\nexit",
                5 => "lddw r2, 10244\nstxdw [r1+88], r2\nlddw r0, 0\nexit",
                6 => "lddw r2, 999\nstxdw [r1+80], r2\nlddw r0, 0\nexit",
                _ => "lddw r0, 0\nexit",
            };
            let mut runtime =
                Runtime::new(root, assemble(&caller), RuntimeConfig::default()).unwrap();
            runtime.add_program(&callee, assemble(callee_body));
            if case == 6 {
                runtime.programs.remove(&callee);
            }
            let ix = instruction(root, &metas, &[]);
            // Cover both public execution paths without assuming transaction rollback.
            for stepping in [false, true] {
                let error = if stepping {
                    runtime.prepare(&ix, &initial).unwrap();
                    let mut count = 0;
                    loop {
                        count += 1;
                        assert!(count < 500);
                        if let Err(error) = runtime.step() {
                            break error;
                        }
                    }
                } else {
                    runtime.run(&ix, &initial).err().expect("CPI must fail")
                };
                match case {
                    0 => assert!(
                        matches!(error, RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::SyscallError(ref message)) if message == "CPI callee returned error: 7")
                    ),
                    1 => assert!(matches!(
                        error,
                        RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InvalidMemoryAccess(
                            u64::MAX
                        ))
                    )),
                    2 => assert!(matches!(
                        error,
                        RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InstructionError(
                            InstructionError::UnbalancedInstruction
                        ))
                    )),
                    3 => assert!(
                        matches!(error, RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::SyscallError(ref message)) if message == &InstructionError::PrivilegeEscalation.to_string()),
                        "case={case}, stepping={stepping}: {error:?}"
                    ),
                    4 => assert!(
                        matches!(error, RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::SyscallError(ref message)) if message == &InstructionError::InvalidRealloc.to_string()),
                        "case={case}, stepping={stepping}: {error:?}"
                    ),
                    5 => assert!(matches!(
                        error,
                        RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InstructionError(
                            InstructionError::InvalidRealloc
                        ))
                    )),
                    _ => assert!(matches!(error, RuntimeError::ProgramNotFound(_))),
                }
                assert!(
                    runtime
                        .log_collector
                        .borrow()
                        .last()
                        .unwrap()
                        .starts_with("Program failed:")
                );
                assert_eq!(runtime.get_account(&key).unwrap().lamports, 100);
            }
        }
    }

    /// Direct self-recursion succeeds. Calling back into an ancestor is rejected
    /// as reentrancy; nested callee errors propagate to the root.
    #[test]
    fn v2_recursion_and_reentrancy() {
        let root = address(200);
        let middle = address(201);
        let leaf = address(202);
        // Same program, finite recursion selected by real instruction data.
        let metas = [AccountMeta::new_readonly(root, false)];
        let initial = [(root, program_account(bpf_loader::ID))];
        let offsets = record_offsets(&initial, &metas);
        let body = format!(
            r#"
            ldxb r7, [r2+0]
            jne r7, 0, done
            mov64 r6, r1
            {}
            done:
            lddw r0, 0
            exit
            "#,
            invoke_signed_v2(offsets[0] + 8, &[], &[1])
        );
        let bytes = assemble(&body);
        let mut runtime = Runtime::new(root, bytes.clone(), RuntimeConfig::default()).unwrap();
        runtime.add_program(&root, bytes);
        assert_eq!(
            runtime
                .run(&instruction(root, &metas, &[0]), &initial)
                .unwrap()
                .exit_code,
            Some(0)
        );
        assert_eq!(
            runtime
                .vm
                .as_ref()
                .unwrap()
                .syscall_handler
                .instruction_trace
                .borrow()
                .len(),
            2
        );
        for case in 0..3 {
            let initial = [
                (root, program_account(bpf_loader::ID)),
                (middle, program_account(bpf_loader::ID)),
                (leaf, program_account(bpf_loader::ID)),
            ];
            let metas = [
                AccountMeta::new_readonly(root, false),
                AccountMeta::new_readonly(middle, false),
                AccountMeta::new_readonly(leaf, false),
            ];
            let offsets = record_offsets(&initial, &metas);
            let root_body = format!(
                r#"
                mov64 r6, r1
                {}
                lddw r0, 0
                exit
                "#,
                invoke_signed_v2(offsets[1] + 8, &[(0, false, false), (2, false, false)], &[])
            );
            let mid_metas = [metas[0].clone(), metas[2].clone()];
            let mid_offsets = record_offsets(&initial, &mid_metas);
            let mid_body = format!(
                r#"
                mov64 r6, r1
                {}
                lddw r0, 0
                exit
                "#,
                invoke_signed_v2(mid_offsets[if case == 0 { 0 } else { 1 }] + 8, &[], &[])
            );
            let mut runtime =
                Runtime::new(root, assemble(&root_body), RuntimeConfig::default()).unwrap();
            runtime.add_program(&middle, assemble(&mid_body));
            runtime.add_program(&root, assemble("lddw r0, 0\nexit"));
            runtime.add_program(
                &leaf,
                assemble(if case == 1 {
                    "lddw r0, 9\nexit"
                } else {
                    "lddw r1, 0xffffffffffffffff\nldxdw r0, [r1+0]\nexit"
                }),
            );
            let error = runtime
                .run(&instruction(root, &metas, &[]), &initial)
                .err()
                .expect("nested call must fail");
            match case {
                0 => assert!(matches!(
                    error,
                    RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InstructionError(
                        InstructionError::ReentrancyNotAllowed
                    ))
                )),
                1 => assert!(
                    matches!(error, RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::SyscallError(message)) if message == "CPI callee returned error: 9")
                ),
                _ => assert!(matches!(
                    error,
                    RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InvalidMemoryAccess(
                        u64::MAX
                    ))
                )),
            }
            assert!(
                !runtime
                    .log_collector
                    .borrow()
                    .iter()
                    .any(|l| l == &format!("Program {middle} success"))
            );
            assert_eq!(
                runtime
                    .vm
                    .as_ref()
                    .unwrap()
                    .syscall_handler
                    .instruction_trace
                    .borrow()
                    .len(),
                3
            );
        }
    }

    /// A first-frame sibling query runs clean across reruns with the trace
    /// resetting each time; unbounded recursion stops at CpiDepthExceeded(4)
    /// and the 64-record trace limit.
    #[test]
    fn v2_cpi_depth_and_trace_limits() {
        let root = address(200);
        let child = address(201);
        let initial = [(child, program_account(bpf_loader::ID))];
        let metas = [AccountMeta::new_readonly(child, false)];
        let offsets = record_offsets(&initial, &metas);
        let query_body = r#"
        lddw r1, 0
        lddw r2, 0xffffffffffffffff
        lddw r3, 0xffffffffffffffff
        lddw r4, 0xffffffffffffffff
        lddw r5, 0xffffffffffffffff
        call sol_get_processed_sibling_instruction
        exit
        "#;
        let body = format!(
            r#"
            mov64 r6, r1
            {}
            lddw r0, 0
            exit
            "#,
            invoke_signed_v2(offsets[0] + 8, &[], &[])
        );
        let mut runtime = Runtime::new(root, assemble(&body), RuntimeConfig::default()).unwrap();
        runtime.add_program(&child, assemble(query_body));
        let ix = instruction(root, &metas, &[]);
        for _ in 0..2 {
            assert_eq!(runtime.run(&ix, &initial).unwrap().exit_code, Some(0));
            assert_eq!(
                runtime
                    .vm
                    .as_ref()
                    .unwrap()
                    .syscall_handler
                    .instruction_trace
                    .borrow()
                    .len(),
                2
            );
        }
        runtime.prepare(&ix, &[]).unwrap();
        let mut count = 0;
        while !runtime.is_halted() {
            runtime.step().unwrap();
            count += 1;
            assert!(count < 300);
        }
        assert_eq!(runtime.exit_code(), Some(0));
        // Recursion uses a valid self account and is bounded by the real CPI limits.
        let metas = [AccountMeta::new_readonly(root, false)];
        let initial = [(root, program_account(bpf_loader::ID))];
        let offsets = record_offsets(&initial, &metas);
        let body = format!(
            r#"
            mov64 r6, r1
            {}
            lddw r0, 0
            exit
            "#,
            invoke_signed_v2(offsets[0] + 8, &[(0, false, false)], &[])
        );
        let bytes = assemble(&body);
        for depth in [4, 100] {
            let mut runtime = Runtime::new(
                root,
                bytes.clone(),
                RuntimeConfig {
                    max_cpi_depth: depth,
                    ..RuntimeConfig::default()
                },
            )
            .unwrap();
            runtime.add_program(&root, bytes.clone());
            let error = runtime
                .run(&instruction(root, &metas, &[]), &initial)
                .err()
                .unwrap();
            if depth == 4 {
                assert!(matches!(error, RuntimeError::CpiDepthExceeded(4)));
                assert_eq!(
                    runtime
                        .vm
                        .as_ref()
                        .unwrap()
                        .syscall_handler
                        .instruction_trace
                        .borrow()
                        .len(),
                    4
                );
            } else {
                assert!(matches!(error, RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InstructionError(solana_instruction_error::InstructionError::MaxInstructionTraceLengthExceeded))));
                assert_eq!(
                    runtime
                        .vm
                        .as_ref()
                        .unwrap()
                        .syscall_handler
                        .instruction_trace
                        .borrow()
                        .len(),
                    64
                );
            }
        }
    }

    /// A callee growing account data past the caller's original capacity fails the
    /// next call with InvalidRealloc and logs the cap, state is not rolled back.
    #[test]
    fn v2_callee_realloc_capped() {
        let root = address(200);
        let callee = address(201);
        let key = address(1);
        let metas = [
            AccountMeta::new(key, false),
            AccountMeta::new_readonly(callee, false),
        ];
        let initial = [
            (key, account(callee, 100, b"abc")),
            (callee, program_account(bpf_loader::ID)),
        ];
        let offsets = record_offsets(&initial, &metas);
        let call = invoke_signed_v2(offsets[1] + 8, &[(0, true, false)], &[]);
        let caller = format!(
            r#"
            mov64 r6, r1
            {call}
            {call}
            lddw r0, 0
            exit
            "#
        );
        let callee_body = r#"
        ldxdw r2, [r1+88]
        jne r2, 3, grow_one
        add64 r2, 10240
        ja save
        grow_one:
        add64 r2, 1
        save:
        stxdw [r1+88], r2
        lddw r0, 0
        exit
        "#;
        let mut runtime = Runtime::new(root, assemble(&caller), RuntimeConfig::default()).unwrap();
        runtime.add_program(&callee, assemble(callee_body));
        let error = runtime
            .run(&instruction(root, &metas, &[]), &initial)
            .err()
            .unwrap();
        assert!(matches!(
            error,
            RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InstructionError(
                solana_instruction_error::InstructionError::InvalidRealloc
            ))
        ));
        assert_eq!(runtime.get_account(&key).unwrap().data.len(), 10_244);
        assert_eq!(
            runtime
                .vm
                .as_ref()
                .unwrap()
                .memory
                .read_u64(Memory::INPUT_START + 88)
                .unwrap(),
            10_243
        );
        assert!(
            runtime
                .log_collector
                .borrow()
                .iter()
                .any(|l| l == "Account data size realloc limited to 10240 in inner instructions")
        );
        assert!(
            !runtime
                .log_collector
                .borrow()
                .iter()
                .any(|l| l == &format!("Program {root} success"))
        );
    }

    /// Two sequential middle->leaf branches: the trace keeps exact heights/parents
    /// across both, and each leaf runs a sibling query without error.
    #[test]
    fn v2_sibling_lookup_across_branches() {
        let root = address(200);
        let middle = address(201);
        let leaf = address(202);
        let initial = [
            (middle, program_account(bpf_loader::ID)),
            (leaf, program_account(bpf_loader::ID)),
        ];
        let metas = [
            AccountMeta::new_readonly(middle, false),
            AccountMeta::new_readonly(leaf, false),
        ];
        let offsets = record_offsets(&initial, &metas);
        let call = invoke_signed_v2(offsets[0] + 8, &[(1, false, false)], &[]);
        let body = format!(
            r#"
            mov64 r6, r1
            {call}
            {call}
            mov64 r0, 0
            exit
            "#
        );
        // The sole callee account is the leaf program; its serialized key is at 16.
        let mid_body = format!(
            r#"
            mov64 r6, r1
            {}
            mov64 r0, 0
            exit
            "#,
            invoke_signed_v2(16, &[], &[])
        );
        let leaf_body = r#"
        mov64 r1, 0
        lddw r2, 0xffffffffffffffff
        lddw r3, 0xffffffffffffffff
        lddw r4, 0xffffffffffffffff
        lddw r5, 0xffffffffffffffff
        call sol_get_processed_sibling_instruction
        exit
        "#;
        let mut runtime = Runtime::new(root, assemble(&body), RuntimeConfig::default()).unwrap();
        runtime.add_program(&middle, assemble(&mid_body));
        runtime.add_program(&leaf, assemble(leaf_body));
        assert_eq!(
            runtime
                .run(&instruction(root, &metas, &[]), &initial)
                .unwrap()
                .exit_code,
            Some(0)
        );
        let handler = &runtime.vm.as_ref().unwrap().syscall_handler;
        let trace = handler.instruction_trace.borrow();
        assert_eq!(trace.len(), 5);
        assert_eq!(
            trace.iter().map(|r| r.stack_height).collect::<Vec<_>>(),
            [1, 2, 3, 2, 3]
        );
        assert_eq!(
            trace.iter().map(|r| r.parent).collect::<Vec<_>>(),
            [None, Some(0), Some(1), Some(0), Some(3)]
        );
        assert_eq!((trace[2].program_id, trace[4].program_id), (leaf, leaf));
    }

    #[test]
    fn elf_source_from_str() {
        let path = escrow_elf_path();
        assert!(matches!(ElfSource::from(path.as_str()), ElfSource::Path(_)));
    }

    #[test]
    fn elf_source_from_bytes_slice() {
        let bytes: &[u8] = &[1, 2, 3];
        assert!(matches!(ElfSource::from(bytes), ElfSource::Bytes(_)));
    }

    #[test]
    fn elf_source_from_vec() {
        assert!(matches!(
            ElfSource::from(vec![1u8, 2, 3]),
            ElfSource::Bytes(_)
        ));
    }

    #[test]
    fn new_from_path() {
        let rt = new_runtime();
        assert_eq!(*rt.current_program_id(), PROGRAM_ID);
        assert!(!rt.get_program().is_empty());
    }

    #[test]
    fn new_from_bytes() {
        let bytes = std::fs::read(escrow_elf_path()).unwrap();
        let rt = Runtime::new(PROGRAM_ID, bytes, RuntimeConfig::default()).unwrap();
        assert!(!rt.get_program().is_empty());
    }

    #[test]
    fn new_bad_path_errors() {
        match Runtime::new(
            PROGRAM_ID,
            "/nonexistent/path/to/program.so",
            RuntimeConfig::default(),
        ) {
            Err(RuntimeError::ElfReadError(_)) => {}
            other => panic!("expected ElfReadError, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn new_invalid_elf_errors() {
        match Runtime::new(PROGRAM_ID, vec![0u8; 8], RuntimeConfig::default()) {
            Err(RuntimeError::ElfReadError(_)) => panic!("expected parse error, got io error"),
            Err(_) => {}
            Ok(_) => panic!("expected error for invalid ELF"),
        }
    }

    #[test]
    fn add_program_accepts_path_and_bytes() {
        let mut rt = new_runtime();
        rt.add_program(&Address::new_unique(), escrow_elf_path().as_str());
        let bytes = std::fs::read(escrow_elf_path()).unwrap();
        rt.add_program(&Address::new_unique(), bytes);
    }

    #[test]
    fn getters_before_prepare_are_defaults() {
        let rt = new_runtime();
        assert_eq!(rt.get_pc(), 0);
        assert!(rt.get_registers().is_none());
        assert!(rt.get_register(2).is_none());
        assert!(rt.read_memory(Memory::INPUT_START, 8).is_none());
        assert!(rt.get_instruction().is_none());
        assert!(rt.get_call_stack().is_none());
        assert!(!rt.is_halted());
        assert!(rt.exit_code().is_none());
        assert_eq!(rt.compute_units_consumed(), 0);
        assert!(rt.get_account(&PROGRAM_ID).is_none());
        assert!(rt.get_accounts().is_empty());
        assert!(rt.drain_logs().is_empty());
    }

    #[test]
    fn set_register_before_prepare_errors() {
        let mut rt = new_runtime();
        let err = rt.set_register(0, 42).unwrap_err();
        assert!(matches!(err, RuntimeError::VmNotPrepared));
    }

    #[test]
    fn step_before_prepare_errors() {
        let mut rt = new_runtime();
        let err = rt.step().unwrap_err();
        assert!(matches!(err, RuntimeError::VmNotPrepared));
    }

    #[test]
    fn config_and_sysvar_accessors() {
        let mut rt = new_runtime();
        assert_eq!(
            rt.config().compute_budget,
            RuntimeConfig::default().compute_budget
        );
        let slot = rt.sysvars().clock.slot;
        rt.sysvars_mut().clock.slot = slot + 5;
        assert_eq!(rt.sysvars().clock.slot, slot + 5);
        assert!(rt.log_collector().borrow().is_empty());
    }

    #[test]
    fn prepare_initializes_vm_state() {
        let mut rt = new_runtime();
        rt.prepare(&empty_instruction(), &[]).unwrap();

        // After prepare the VM exists: getters now return Some / live values.
        assert!(rt.get_registers().is_some());
        assert!(rt.get_call_stack().is_some());
        assert!(rt.get_instruction().is_some());
        let r2 = rt.get_register(2).unwrap();
        assert!(r2 >= Memory::INPUT_START);
        assert!(rt.read_memory(Memory::INPUT_START, 8).is_some());
        let logs = rt.log_collector().borrow().clone();
        assert!(logs.iter().any(|l| l.contains("invoke [1]")));
    }

    #[test]
    fn set_register_after_prepare_and_out_of_range() {
        let mut rt = new_runtime();
        rt.prepare(&empty_instruction(), &[]).unwrap();

        rt.set_register(3, 0xdead_beef).unwrap();
        assert_eq!(rt.get_register(3), Some(0xdead_beef));

        let err = rt.set_register(99, 1).unwrap_err();
        assert!(matches!(err, RuntimeError::RegisterOutOfRange(99)));
    }

    #[test]
    fn step_drives_program_to_clean_halt() {
        let mut rt = new_runtime();
        rt.prepare(&empty_instruction(), &[]).unwrap();

        let mut steps = 0;
        while !rt.is_halted() {
            rt.step().expect("step should not trap on this program");
            steps += 1;
            assert!(steps <= 100_000, "program did not terminate");
        }
        assert!(steps > 0);
        assert!(rt.is_halted());
        assert!(rt.exit_code().is_some());
    }

    #[test]
    fn run_returns_ok_with_nonzero_exit_and_logs() {
        let mut rt = new_runtime();
        let exec = rt.run(&empty_instruction(), &[]).unwrap();

        assert!(matches!(exec.exit_code, Some(code) if code != 0));
        assert!(exec.compute_units_consumed > 0);

        assert!(exec.logs.iter().any(|l| l.contains("invoke [1]")));
        assert!(exec.logs.iter().any(|l| l.contains("consumed")));
        assert!(exec.logs.iter().any(|l| l.contains("failed: exit code")));
    }
}
