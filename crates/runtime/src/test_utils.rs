use {
    sbpf_assembler::{Assembler, AssemblerOption},
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
};

pub fn address(seed: u8) -> Address {
    Address::new_from_array([seed; 32])
}

pub fn account(owner: Address, lamports: u64, data: &[u8]) -> Account {
    Account {
        owner,
        lamports,
        data: data.to_vec(),
        executable: false,
        rent_epoch: 0,
    }
}

pub fn program_account(owner: Address) -> Account {
    Account {
        executable: true,
        ..account(owner, 1, &[])
    }
}

pub fn instruction(program_id: Address, accounts: &[AccountMeta], data: &[u8]) -> Instruction {
    Instruction {
        program_id,
        accounts: accounts.to_vec(),
        data: data.to_vec(),
    }
}

pub fn assemble(body: &str) -> Vec<u8> {
    let source = format!(
        r#"
        .globl entrypoint
        entrypoint:
        {body}
        "#
    );
    Assembler::new(AssemblerOption::default())
        .assemble(&source)
        .unwrap_or_else(|errors| panic!("fixture assembly failed: {errors:?}\n{source}"))
}

/// Emit assembly for a `sol_invoke_signed_v2` call: builds the request header,
/// account metas, and instruction data in stack scratch space below r10.
/// `program_key_offset` locates the callee's key in the serialized input.
pub fn invoke_signed_v2(
    program_key_offset: u64,
    metas: &[(u16, bool, bool)],
    data: &[u8],
) -> String {
    assert!(metas.len() <= 16 && data.len() <= 256);
    let metas_len = metas.len();
    let mut code = format!(
        r#"
        mov64 r1, r10
        sub64 r1, 512
        mov64 r2, r6
        add64 r2, {program_key_offset}
        stxdw [r1+0], r2
        mov64 r2, r10
        sub64 r2, 448
        stxdw [r1+8], r2
        mov64 r3, {metas_len}
        stxdw [r1+16], r3
        "#,
    );
    for (i, &(index, writable, signer)) in metas.iter().enumerate() {
        let value = u32::from(index) | (u32::from(writable) << 16) | (u32::from(signer) << 24);
        let offset = i * 4;
        code += &format!(
            r#"
            mov64 r3, {value}
            stxw [r2+{offset}], r3
            "#
        );
    }
    code += r#"
        mov64 r2, r10
        sub64 r2, 384
        stxdw [r1+24], r2
        "#;
    for (i, byte) in data.iter().enumerate() {
        code += &format!(
            r#"
            mov64 r3, {byte}
            stxb [r2+{i}], r3
            "#
        );
    }
    code += &format!(
        r#"
        mov64 r3, {data_len}
        stxdw [r1+32], r3
        lddw r2, 0xffffffffffffffff
        mov64 r3, 0
        lddw r4, 0xffffffffffffffff
        lddw r5, 0xffffffffffffffff
        call sol_invoke_signed_v2
        "#,
        data_len = data.len()
    );
    code
}

/// Obtain offsets from the actual serializer for each test's explicit layout.
pub fn record_offsets(accounts: &[(Address, Account)], metas: &[AccountMeta]) -> Vec<u64> {
    let state = accounts.iter().cloned().collect();
    crate::serialize::serialize_parameters_with_metadata(&state, metas, &[], &address(200))
        .unwrap()
        .accounts_metadata
        .iter()
        .map(|m| m.vm_addr - sbpf_vm::memory::Memory::INPUT_START)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "fixture assembly failed")]
    fn assemble_panics_on_invalid_source() {
        assemble("invalid_mnemonic r1, r2");
    }
}
