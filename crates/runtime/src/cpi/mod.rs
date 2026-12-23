pub mod builtins;
pub mod request;
pub mod sync;
pub mod v2;
pub mod validate;

use {
    crate::{
        config::{ExecutionCost, RuntimeConfig, SysvarContext},
        elf::load_elf,
        errors::{RuntimeError, RuntimeResult},
        runtime::LogCollector,
        serialize,
        syscalls::{
            RuntimeSyscallHandler,
            sibling::{InstructionTrace, record_instruction},
        },
    },
    base64::{Engine, engine::general_purpose::STANDARD as BASE64},
    request::CpiRequest,
    sbpf_vm::{
        compute::ComputeMeter,
        memory::Memory,
        vm::{SbpfVm, SbpfVmConfig},
    },
    solana_account::Account,
    solana_address::Address,
    solana_instruction::AccountMeta,
    solana_sdk_ids::{
        bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, loader_v4, native_loader,
    },
    std::collections::HashMap,
};

pub type ReturnData = Option<(Address, Vec<u8>)>;

pub struct CpiOutput {
    pub exit_code: u64,
    pub return_data: ReturnData,
    pub compute_consumed: u64,
}

pub type CpiExecResult = RuntimeResult<CpiOutput>;

pub struct CpiContext<'a> {
    pub request: CpiRequest,
    pub programs: &'a HashMap<Address, Vec<u8>>,
    pub accounts: &'a mut HashMap<Address, Account>,
    pub config: &'a RuntimeConfig,
    pub sysvars: &'a SysvarContext,
    pub compute_remaining: u64,
    pub cpi_depth: usize,
    pub caller_account_metas: &'a [AccountMeta],
    pub log_collector: &'a LogCollector,
}

pub fn execute_cpi(ctx: &mut CpiContext) -> CpiExecResult {
    execute_cpi_with_trace(ctx, &InstructionTrace::default(), None, false)
}

pub(crate) fn execute_cpi_with_trace(
    ctx: &mut CpiContext,
    trace: &InstructionTrace,
    parent: Option<usize>,
    is_v2: bool,
) -> CpiExecResult {
    if ctx.cpi_depth >= ctx.config.max_cpi_depth {
        return Err(RuntimeError::CpiDepthExceeded(ctx.config.max_cpi_depth));
    }

    validate::check_privileges(&ctx.request, ctx.caller_account_metas)?;

    if trace.borrow().len() >= ExecutionCost::default().max_instruction_trace_length {
        return Err(sbpf_vm::errors::SbpfVmError::from(
            solana_instruction_error::InstructionError::MaxInstructionTraceLengthExceeded,
        )
        .into());
    }
    let account_metas: Vec<AccountMeta> = ctx
        .request
        .accounts
        .iter()
        .map(|meta| AccountMeta {
            pubkey: meta.pubkey,
            is_signer: meta.is_signer,
            is_writable: meta.is_writable,
        })
        .collect();
    let current = record_instruction(
        trace,
        parent,
        ctx.cpi_depth as u64 + 1,
        ctx.request.program_id,
        &ctx.request.data,
        &account_metas,
    );
    if is_v2 {
        let mut ancestor = parent;
        let trace = trace.borrow();
        while let Some(index) = ancestor {
            let frame = &trace[index];
            if frame.program_id == ctx.request.program_id
                && parent.is_some_and(|parent| trace[parent].program_id != ctx.request.program_id)
            {
                return Err(sbpf_vm::errors::SbpfVmError::from(
                    solana_instruction_error::InstructionError::ReentrancyNotAllowed,
                )
                .into());
            }
            ancestor = frame.parent;
        }
        let owner = ctx
            .accounts
            .get(&ctx.request.program_id)
            .ok_or(solana_instruction_error::InstructionError::MissingAccount)
            .map_err(sbpf_vm::errors::SbpfVmError::from)?
            .owner;
        let supported = if builtins::is_builtin(&ctx.request.program_id) {
            native_loader::check_id(&owner)
        } else {
            bpf_loader::check_id(&owner)
                || bpf_loader_deprecated::check_id(&owner)
                || bpf_loader_upgradeable::check_id(&owner)
                || loader_v4::check_id(&owner)
        };
        if !supported {
            return Err(sbpf_vm::errors::SbpfVmError::from(
                solana_instruction_error::InstructionError::UnsupportedProgramId,
            )
            .into());
        }
    }

    ctx.log_collector.borrow_mut().push(format!(
        "Program {} invoke [{}]",
        ctx.request.program_id,
        ctx.cpi_depth + 1
    ));

    if builtins::is_builtin(&ctx.request.program_id) {
        let before = is_v2.then(|| ctx.accounts.clone());
        let mut all_signers = ctx.request.signers.clone();
        for meta in &ctx.request.accounts {
            if meta.is_signer && !all_signers.contains(&meta.pubkey) {
                all_signers.push(meta.pubkey);
            }
        }
        let consumed = builtins::execute_builtin(
            &ctx.request.program_id,
            ctx.accounts,
            &ctx.request,
            &all_signers,
            ctx.compute_remaining,
        )?;
        if let Some(before) = before {
            v2::validate_builtin_changes(
                &account_metas,
                &before,
                ctx.accounts,
                &ctx.request.program_id,
            )?;
        }
        ctx.log_collector.borrow_mut().push(format!(
            "Program {} consumed {} of {} compute units",
            ctx.request.program_id, consumed, ctx.compute_remaining
        ));
        ctx.log_collector
            .borrow_mut()
            .push(format!("Program {} success", ctx.request.program_id));
        return Ok(CpiOutput {
            exit_code: 0,
            return_data: None,
            compute_consumed: consumed,
        });
    }

    execute_elf_cpi(ctx, trace, current, is_v2)
}

fn execute_elf_cpi(
    ctx: &mut CpiContext,
    trace: &InstructionTrace,
    current: usize,
    is_v2: bool,
) -> CpiExecResult {
    let elf_bytes = ctx
        .programs
        .get(&ctx.request.program_id)
        .ok_or_else(|| RuntimeError::ProgramNotFound(ctx.request.program_id.to_string()))?;

    let (instructions, rodata, entrypoint) = load_elf(elf_bytes)?;

    let account_metas: Vec<AccountMeta> = ctx
        .request
        .accounts
        .iter()
        .map(|a| AccountMeta {
            pubkey: a.pubkey,
            is_signer: a.is_signer,
            is_writable: a.is_writable,
        })
        .collect();
    let account_metas = serialize::effective_account_metas(&account_metas);

    let serialized = serialize::serialize_parameters_with_metadata(
        ctx.accounts,
        &account_metas,
        &ctx.request.data,
        &ctx.request.program_id,
    )?;

    let vm_config = SbpfVmConfig {
        compute_unit_limit: ctx.compute_remaining,
        max_call_depth: ctx.config.max_call_depth,
        heap_size: ctx.config.heap_size,
    };

    let mut handler = RuntimeSyscallHandler::new(
        ExecutionCost::default(),
        ctx.request.program_id,
        ctx.sysvars.clone(),
        ctx.log_collector.clone(),
    );
    handler.stack_height = ctx.cpi_depth as u64 + 1;
    handler.accounts_metadata = serialized.accounts_metadata;
    handler.account_state = ctx.accounts.clone();
    handler.instruction_trace = trace.clone();
    handler.instruction_index = current;

    let mut callee_vm =
        SbpfVm::new_with_config(instructions, serialized.input, rodata, handler, vm_config);
    callee_vm.compute_meter = ComputeMeter::new(ctx.compute_remaining);
    callee_vm.set_entrypoint(entrypoint);
    callee_vm.registers[2] = Memory::INPUT_START + serialized.instruction_data_offset as u64;

    loop {
        if let Err(e) = callee_vm.step() {
            return Err(e.into());
        }

        if let Some(nested_request) = callee_vm.syscall_handler.pending_cpi.take() {
            let is_v2 = std::mem::take(&mut callee_vm.syscall_handler.pending_cpi_v2);
            if is_v2 {
                v2::sync_from_vm(
                    &callee_vm.memory,
                    &callee_vm.syscall_handler.accounts_metadata,
                    Some(&nested_request.caller_accounts),
                    ctx.accounts,
                    &ctx.request.program_id,
                )?;
            } else {
                sync::sync_from_caller(
                    &callee_vm.memory,
                    &nested_request.caller_accounts,
                    ctx.accounts,
                )?;
            }

            let caller_accounts_for_sync = nested_request.caller_accounts;
            let nested_consumed = callee_vm.compute_meter.get_consumed();
            let nested_remaining = ctx.compute_remaining.saturating_sub(nested_consumed);

            let nested_cpi_request = CpiRequest {
                program_id: nested_request.program_id,
                accounts: nested_request.accounts,
                data: nested_request.data,
                caller_accounts: Vec::new(),
                signers: nested_request.signers,
            };

            let mut nested_ctx = CpiContext {
                request: nested_cpi_request,
                programs: ctx.programs,
                accounts: ctx.accounts,
                config: ctx.config,
                sysvars: ctx.sysvars,
                compute_remaining: nested_remaining,
                cpi_depth: ctx.cpi_depth + 1,
                caller_account_metas: &account_metas,
                log_collector: ctx.log_collector,
            };

            let nested_output =
                execute_cpi_with_trace(&mut nested_ctx, trace, Some(current), is_v2)?;

            callee_vm
                .compute_meter
                .consume(nested_output.compute_consumed)?;
            callee_vm.syscall_handler.return_data = nested_output.return_data;

            if nested_output.exit_code != 0 {
                let consumed = callee_vm.compute_meter.get_consumed();
                return Ok(CpiOutput {
                    exit_code: nested_output.exit_code,
                    return_data: callee_vm.syscall_handler.return_data.take(),
                    compute_consumed: consumed,
                });
            }

            if is_v2 {
                v2::sync_to_caller(
                    &mut callee_vm.memory,
                    &caller_accounts_for_sync,
                    &callee_vm.syscall_handler.accounts_metadata,
                    ctx.accounts,
                    ctx.log_collector,
                )?;
            } else {
                sync::sync_to_caller(
                    &mut callee_vm.memory,
                    &caller_accounts_for_sync,
                    ctx.accounts,
                )?;
            }
            callee_vm.syscall_handler.account_state = ctx.accounts.clone();
        }

        if callee_vm.halted {
            break;
        }
    }

    let exit_code = callee_vm.exit_code.unwrap_or(0);
    let callee_return_data = callee_vm.syscall_handler.return_data.take();
    let consumed = callee_vm.compute_meter.get_consumed();

    if exit_code != 0 {
        ctx.log_collector.borrow_mut().push(format!(
            "Program {} consumed {} of {} compute units",
            ctx.request.program_id, consumed, ctx.compute_remaining
        ));
        ctx.log_collector.borrow_mut().push(format!(
            "Program {} failed: exit code {}",
            ctx.request.program_id, exit_code
        ));
        return Ok(CpiOutput {
            exit_code,
            return_data: callee_return_data,
            compute_consumed: consumed,
        });
    }

    if is_v2 {
        v2::sync_from_vm(
            &callee_vm.memory,
            &callee_vm.syscall_handler.accounts_metadata,
            None,
            ctx.accounts,
            &ctx.request.program_id,
        )?;
    } else {
        serialize::deserialize_parameters(
            ctx.accounts,
            &account_metas,
            &callee_vm.memory.input,
            &serialized.pre_lens,
            &ctx.request.program_id,
        )?;
    }

    if let Some((ref pid, ref data)) = callee_return_data
        && !data.is_empty()
    {
        ctx.log_collector.borrow_mut().push(format!(
            "Program return: {} {}",
            pid,
            BASE64.encode(data)
        ));
    }

    ctx.log_collector.borrow_mut().push(format!(
        "Program {} consumed {} of {} compute units",
        ctx.request.program_id, consumed, ctx.compute_remaining
    ));
    ctx.log_collector
        .borrow_mut()
        .push(format!("Program {} success", ctx.request.program_id));

    Ok(CpiOutput {
        exit_code: 0,
        return_data: callee_return_data,
        compute_consumed: consumed,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::cpi::request::CpiAccountMeta,
        solana_system_interface::{instruction::SystemInstruction, program as system_program},
        std::{cell::RefCell, rc::Rc},
    };

    fn addr(seed: u8) -> Address {
        Address::new_from_array([seed; 32])
    }

    fn log_collector() -> LogCollector {
        Rc::new(RefCell::new(Vec::new()))
    }

    fn system_account(lamports: u64) -> Account {
        Account {
            lamports,
            data: vec![],
            owner: system_program::ID,
            executable: false,
            rent_epoch: 0,
        }
    }

    fn traced_call(
        program: Address,
        body: &str,
        owner: Option<Address>,
        trace: &InstructionTrace,
        parent: Option<usize>,
        depth: usize,
        config: &RuntimeConfig,
    ) -> CpiExecResult {
        let programs = HashMap::from([(program, crate::test_utils::assemble(body))]);
        let mut accounts = HashMap::new();
        if let Some(owner) = owner {
            accounts.insert(program, crate::test_utils::program_account(owner));
        }
        let logs = log_collector();
        let sysvars = SysvarContext::default();
        let mut ctx = CpiContext {
            request: CpiRequest {
                program_id: program,
                accounts: vec![],
                data: vec![],
                caller_accounts: vec![],
                signers: vec![],
            },
            programs: &programs,
            accounts: &mut accounts,
            config,
            sysvars: &sysvars,
            compute_remaining: 1_000_000,
            cpi_depth: depth,
            caller_account_metas: &[],
            log_collector: &logs,
        };
        execute_cpi_with_trace(&mut ctx, trace, parent, true)
    }

    #[test]
    fn v2_cpi_owner_and_limit_checks() {
        let program = addr(30);
        let config = RuntimeConfig::default();
        for owner in [
            bpf_loader::ID,
            bpf_loader_deprecated::ID,
            bpf_loader_upgradeable::ID,
            loader_v4::ID,
        ] {
            assert_eq!(
                traced_call(
                    program,
                    "lddw r0, 0\nexit",
                    Some(owner),
                    &InstructionTrace::default(),
                    None,
                    1,
                    &config
                )
                .unwrap()
                .exit_code,
                0
            );
        }
        for owner in [None, Some(native_loader::ID)] {
            let result = traced_call(
                program,
                "lddw r0, 0\nexit",
                owner,
                &InstructionTrace::default(),
                None,
                1,
                &config,
            );
            assert!(
                matches!(result, Err(RuntimeError::VmError(sbpf_vm::errors::SbpfVmError::InstructionError(error))) if error == if owner.is_none() { solana_instruction_error::InstructionError::MissingAccount } else { solana_instruction_error::InstructionError::UnsupportedProgramId })
            );
        }
        assert!(matches!(
            traced_call(
                system_program::ID,
                "lddw r0, 0\nexit",
                Some(bpf_loader::ID),
                &InstructionTrace::default(),
                None,
                1,
                &config
            ),
            Err(RuntimeError::VmError(
                sbpf_vm::errors::SbpfVmError::InstructionError(
                    solana_instruction_error::InstructionError::UnsupportedProgramId
                )
            ))
        ));
        let trace = InstructionTrace::default();
        for _ in 0..64 {
            record_instruction(&trace, None, 1, addr(9), &[], &[]);
        }
        assert!(matches!(
            traced_call(
                program,
                "lddw r0, 0\nexit",
                Some(bpf_loader::ID),
                &trace,
                None,
                1,
                &config
            ),
            Err(RuntimeError::VmError(
                sbpf_vm::errors::SbpfVmError::InstructionError(
                    solana_instruction_error::InstructionError::MaxInstructionTraceLengthExceeded
                )
            ))
        ));
        assert_eq!(trace.borrow().len(), 64);
        assert!(matches!(
            traced_call(
                program,
                "lddw r0, 0\nexit",
                Some(bpf_loader::ID),
                &InstructionTrace::default(),
                None,
                4,
                &config
            ),
            Err(RuntimeError::CpiDepthExceeded(4))
        ));
        let trace = InstructionTrace::default();
        record_instruction(&trace, None, 1, program, &[], &[]);
        assert_eq!(
            traced_call(
                program,
                "lddw r0, 0\nexit",
                Some(bpf_loader::ID),
                &trace,
                Some(0),
                1,
                &config
            )
            .unwrap()
            .exit_code,
            0
        );
        let middle = record_instruction(&trace, Some(0), 2, addr(31), &[], &[]);
        assert!(matches!(
            traced_call(
                program,
                "lddw r0, 0\nexit",
                Some(bpf_loader::ID),
                &trace,
                Some(middle),
                2,
                &config
            ),
            Err(RuntimeError::VmError(
                sbpf_vm::errors::SbpfVmError::InstructionError(
                    solana_instruction_error::InstructionError::ReentrancyNotAllowed
                )
            ))
        ));
        // The rejected invocation was already recorded by this implementation.
        assert_eq!(trace.borrow().last().unwrap().program_id, program);
    }

    #[test]
    fn execute_cpi_program_not_found() {
        let config = RuntimeConfig::default();
        let sysvars = SysvarContext::default();
        let programs: HashMap<Address, Vec<u8>> = HashMap::new();
        let mut accounts: HashMap<Address, Account> = HashMap::new();
        let logs = log_collector();

        // Non-builtin program that was never registered via add_program.
        let request = CpiRequest {
            program_id: addr(9),
            accounts: Vec::new(),
            data: Vec::new(),
            caller_accounts: Vec::new(),
            signers: Vec::new(),
        };
        let mut ctx = CpiContext {
            request,
            programs: &programs,
            accounts: &mut accounts,
            config: &config,
            sysvars: &sysvars,
            compute_remaining: 200_000,
            cpi_depth: 0,
            caller_account_metas: &[],
            log_collector: &logs,
        };

        match execute_cpi(&mut ctx) {
            Err(RuntimeError::ProgramNotFound(_)) => {}
            Err(other) => panic!("expected ProgramNotFound, got {other:?}"),
            Ok(_) => panic!("expected ProgramNotFound error"),
        }
    }

    #[test]
    fn execute_cpi_depth_exceeded() {
        let config = RuntimeConfig::default();
        let sysvars = SysvarContext::default();
        let programs: HashMap<Address, Vec<u8>> = HashMap::new();
        let mut accounts: HashMap<Address, Account> = HashMap::new();
        let logs = log_collector();

        let request = CpiRequest {
            program_id: addr(9),
            accounts: Vec::new(),
            data: Vec::new(),
            caller_accounts: Vec::new(),
            signers: Vec::new(),
        };
        let mut ctx = CpiContext {
            request,
            programs: &programs,
            accounts: &mut accounts,
            config: &config,
            sysvars: &sysvars,
            compute_remaining: 200_000,
            cpi_depth: config.max_cpi_depth, // already at the limit
            caller_account_metas: &[],
            log_collector: &logs,
        };

        match execute_cpi(&mut ctx) {
            Err(RuntimeError::CpiDepthExceeded(_)) => {}
            Err(other) => panic!("expected CpiDepthExceeded, got {other:?}"),
            Ok(_) => panic!("expected CpiDepthExceeded error"),
        }
    }

    #[test]
    fn execute_cpi_dispatches_system_transfer_builtin() {
        let config = RuntimeConfig::default();
        let sysvars = SysvarContext::default();
        let programs: HashMap<Address, Vec<u8>> = HashMap::new();
        let logs = log_collector();

        let from = addr(1);
        let to = addr(2);
        let mut accounts =
            HashMap::from([(from, system_account(1_000_000)), (to, system_account(0))]);

        let request = CpiRequest {
            program_id: system_program::ID,
            accounts: vec![
                CpiAccountMeta {
                    pubkey: from,
                    is_signer: true,
                    is_writable: true,
                },
                CpiAccountMeta {
                    pubkey: to,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data: wincode::serialize(&SystemInstruction::Transfer { lamports: 400_000 }).unwrap(),
            caller_accounts: Vec::new(),
            signers: Vec::new(),
        };

        let caller_metas = vec![
            AccountMeta {
                pubkey: from,
                is_signer: true,
                is_writable: true,
            },
            AccountMeta {
                pubkey: to,
                is_signer: false,
                is_writable: true,
            },
        ];

        let mut ctx = CpiContext {
            request,
            programs: &programs,
            accounts: &mut accounts,
            config: &config,
            sysvars: &sysvars,
            compute_remaining: 200_000,
            cpi_depth: 0,
            caller_account_metas: &caller_metas,
            log_collector: &logs,
        };

        let output = execute_cpi(&mut ctx).unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(accounts[&from].lamports, 600_000);
        assert_eq!(accounts[&to].lamports, 400_000);
        assert!(logs.borrow().iter().any(|l| l.contains("invoke [1]")));
        assert!(logs.borrow().iter().any(|l| l.contains("success")));
    }
}
