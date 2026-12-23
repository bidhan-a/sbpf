use {
    crate::{
        cpi::validate::check_account_change,
        errors::{RuntimeError, RuntimeResult},
    },
    sbpf_vm::memory::Memory,
    solana_account::Account,
    solana_address::Address,
    solana_instruction::AccountMeta,
    std::{collections::HashMap, mem::size_of},
};

const ALIGN_OF_U64: usize = 8;
pub(crate) const MAX_PERMITTED_DATA_INCREASE: usize = 10240;
const NON_DUP_MARKER: u8 = 0xff;

struct Serializer {
    buffer: Vec<u8>,
}

impl Serializer {
    fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    fn write<T>(&mut self, value: T) {
        let bytes =
            unsafe { std::slice::from_raw_parts(&value as *const T as *const u8, size_of::<T>()) };
        self.buffer.extend_from_slice(bytes);
    }

    fn write_all(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    fn write_account_data(&mut self, data: &[u8]) {
        self.write_all(data);
        self.buffer
            .extend(std::iter::repeat_n(0u8, MAX_PERMITTED_DATA_INCREASE));
        let alignment_needed = (ALIGN_OF_U64 - (self.buffer.len() % ALIGN_OF_U64)) % ALIGN_OF_U64;
        self.buffer
            .extend(std::iter::repeat_n(0u8, alignment_needed));
    }

    fn finish(self) -> Vec<u8> {
        self.buffer
    }
}

enum SerializeAccount {
    Account(Address, Account, bool, bool),
    Duplicate(u8),
}

/// Trusted addresses recorded by the serializer, including shared records for duplicates.
#[derive(Debug, Clone)]
pub struct SerializedAccountMetadata {
    pub pubkey: Address,
    pub vm_addr: u64,
    pub original_data_len: usize,
    pub executable: bool,
    pub is_signer: bool,
    pub is_writable: bool,
}

pub struct SerializedParameters {
    pub input: Vec<u8>,
    pub pre_lens: Vec<usize>,
    pub instruction_data_offset: usize,
    pub accounts_metadata: Vec<SerializedAccountMetadata>,
}

pub(crate) fn effective_account_metas(metas: &[AccountMeta]) -> Vec<AccountMeta> {
    metas
        .iter()
        .map(|meta| {
            let mut effective = meta.clone();
            for other in metas.iter().filter(|other| other.pubkey == meta.pubkey) {
                effective.is_signer |= other.is_signer;
                effective.is_writable |= other.is_writable;
            }
            effective
        })
        .collect()
}

pub fn serialize_parameters(
    accounts: &HashMap<Address, Account>,
    account_metas: &[AccountMeta],
    instruction_data: &[u8],
    program_id: &Address,
) -> RuntimeResult<(Vec<u8>, Vec<usize>, usize)> {
    let serialized =
        serialize_parameters_with_metadata(accounts, account_metas, instruction_data, program_id)?;
    Ok((
        serialized.input,
        serialized.pre_lens,
        serialized.instruction_data_offset,
    ))
}

pub fn serialize_parameters_with_metadata(
    accounts: &HashMap<Address, Account>,
    account_metas: &[AccountMeta],
    instruction_data: &[u8],
    program_id: &Address,
) -> RuntimeResult<SerializedParameters> {
    let account_metas = effective_account_metas(account_metas);
    let mut seen: HashMap<Address, usize> = HashMap::new();
    let mut serialize_accounts = Vec::with_capacity(account_metas.len());

    for (i, meta) in account_metas.iter().enumerate() {
        if let Some(&first_idx) = seen.get(&meta.pubkey) {
            serialize_accounts.push(SerializeAccount::Duplicate(first_idx as u8));
        } else {
            seen.insert(meta.pubkey, i);
            let account = accounts.get(&meta.pubkey).ok_or_else(|| {
                RuntimeError::MissingAccount(format!("Missing account data for {}", meta.pubkey))
            })?;
            serialize_accounts.push(SerializeAccount::Account(
                meta.pubkey,
                account.clone(),
                meta.is_signer,
                meta.is_writable,
            ));
        }
    }

    let mut s = Serializer::new();
    let mut pre_lens: Vec<usize> = Vec::new();
    let mut accounts_metadata: Vec<SerializedAccountMetadata> =
        Vec::with_capacity(account_metas.len());
    s.write::<u64>((serialize_accounts.len() as u64).to_le());

    for account in serialize_accounts {
        match account {
            SerializeAccount::Account(pubkey, acct, is_signer, is_writable) => {
                accounts_metadata.push(SerializedAccountMetadata {
                    pubkey,
                    vm_addr: Memory::INPUT_START + s.buffer.len() as u64,
                    original_data_len: acct.data.len(),
                    executable: acct.executable,
                    is_signer,
                    is_writable,
                });
                s.write::<u8>(NON_DUP_MARKER);
                s.write::<u8>(is_signer as u8);
                s.write::<u8>(is_writable as u8);
                s.write::<u8>(acct.executable as u8);
                s.write_all(&[0u8; 4]);
                s.write_all(pubkey.as_ref());
                s.write_all(acct.owner.as_ref());
                s.write::<u64>(acct.lamports.to_le());
                pre_lens.push(acct.data.len());
                s.write::<u64>((acct.data.len() as u64).to_le());
                s.write_account_data(&acct.data);
                s.write::<u64>(acct.rent_epoch.to_le());
            }
            SerializeAccount::Duplicate(position) => {
                accounts_metadata.push(accounts_metadata[position as usize].clone());
                s.write::<u8>(position);
                s.write_all(&[0u8; 7]);
            }
        }
    }

    s.write::<u64>((instruction_data.len() as u64).to_le());
    let instruction_data_offset = s.buffer.len();
    s.write_all(instruction_data);
    s.write_all(program_id.as_ref());

    Ok(SerializedParameters {
        input: s.finish(),
        pre_lens,
        instruction_data_offset,
        accounts_metadata,
    })
}

struct Deserializer<'a> {
    buffer: &'a [u8],
    offset: usize,
}

impl<'a> Deserializer<'a> {
    fn new(buffer: &'a [u8]) -> Self {
        Self { buffer, offset: 0 }
    }

    fn read_u64(&mut self) -> u64 {
        let bytes: [u8; 8] = self.buffer[self.offset..self.offset + 8]
            .try_into()
            .unwrap_or([0u8; 8]);
        self.offset += 8;
        u64::from_le_bytes(bytes)
    }

    fn skip(&mut self, n: usize) {
        self.offset += n;
    }

    fn read_address(&mut self) -> Address {
        let bytes: [u8; 32] = self.buffer[self.offset..self.offset + 32]
            .try_into()
            .unwrap_or([0u8; 32]);
        self.offset += 32;
        Address::from(bytes)
    }

    fn read_account_data(&mut self, post_len: usize, pre_len: usize) -> &'a [u8] {
        let data = &self.buffer[self.offset..self.offset + post_len];
        // Skip using original length to stay aligned with the serialized layout.
        self.offset += pre_len;
        self.offset += MAX_PERMITTED_DATA_INCREASE;
        let align = (ALIGN_OF_U64 - (self.offset % ALIGN_OF_U64)) % ALIGN_OF_U64;
        self.offset += align;
        data
    }
}

pub fn deserialize_parameters(
    accounts: &mut HashMap<Address, Account>,
    account_metas: &[AccountMeta],
    input: &[u8],
    pre_lens: &[usize],
    callee_program_id: &Address,
) -> RuntimeResult<()> {
    let mut d = Deserializer::new(input);
    let _num_accounts = d.read_u64();
    let mut seen: HashMap<Address, usize> = HashMap::new();
    let mut pre_len_idx = 0;

    for (i, meta) in account_metas.iter().enumerate() {
        if seen.contains_key(&meta.pubkey) {
            d.skip(8); // duplicate: index(1) + padding(7)
            continue;
        }
        seen.insert(meta.pubkey, i);

        let pre_len = pre_lens.get(pre_len_idx).copied().unwrap_or(0);
        pre_len_idx += 1;

        d.skip(8); // dup_marker + is_signer + is_writable + executable + padding
        d.skip(32); // pubkey
        let owner = d.read_address();
        let lamports = d.read_u64();
        let data_len = d.read_u64() as usize;
        let data = d.read_account_data(data_len, pre_len);
        let _rent_epoch = d.read_u64();

        if meta.is_writable
            && let Some(account) = accounts.get_mut(&meta.pubkey)
        {
            check_account_change(
                callee_program_id,
                &meta.pubkey,
                account,
                &owner,
                lamports,
                data,
            )?;
            account.lamports = lamports;
            account.data = data.to_vec();
            account.owner = owner;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: Address = Address::new_from_array([1u8; 32]);
    const OTHER: Address = Address::new_from_array([2u8; 32]);
    const ACCT_1: Address = Address::new_from_array([10u8; 32]);
    const ACCT_2: Address = Address::new_from_array([11u8; 32]);

    fn make_account(owner: Address, lamports: u64, data: &[u8]) -> Account {
        Account {
            lamports,
            data: data.to_vec(),
            owner,
            executable: false,
            rent_epoch: 0,
        }
    }

    fn accounts_map(list: &[(Address, Account)]) -> HashMap<Address, Account> {
        list.iter().cloned().collect()
    }

    #[test]
    fn metadata_addresses_match_real_record_fields_and_compatibility_entry_point() {
        let mut executable = make_account(OTHER, 200, b"hello");
        executable.executable = true;
        executable.rent_epoch = 99;
        let accounts = accounts_map(&[
            (ACCT_1, make_account(PROGRAM, 100, b"")),
            (ACCT_2, executable),
        ]);
        let metas = [
            AccountMeta::new_readonly(ACCT_1, true),
            AccountMeta::new(ACCT_2, false),
        ];
        let serialized =
            serialize_parameters_with_metadata(&accounts, &metas, b"instruction", &PROGRAM)
                .unwrap();
        let (input, pre_lens, offset) =
            serialize_parameters(&accounts, &metas, b"instruction", &PROGRAM).unwrap();
        assert_eq!(serialized.input, input);
        assert_eq!(serialized.pre_lens, pre_lens);
        assert_eq!(serialized.instruction_data_offset, offset);
        assert_eq!(pre_lens, [0, 5]);
        let memory = Memory::new(input, vec![], 16, 16);
        let mut record = Memory::INPUT_START + 8;
        for (index, metadata) in serialized.accounts_metadata.iter().enumerate() {
            let account = &accounts[&metas[index].pubkey];
            assert_eq!(metadata.vm_addr, record);
            assert_eq!(record % 8, 0);
            assert_eq!(metadata.pubkey, metas[index].pubkey);
            assert_eq!(metadata.original_data_len, account.data.len());
            assert_eq!(metadata.executable, account.executable);
            assert_eq!(
                (metadata.is_signer, metadata.is_writable),
                (metas[index].is_signer, metas[index].is_writable)
            );
            assert_eq!(
                memory.read_bytes(record, 4).unwrap(),
                &[
                    0xff,
                    metadata.is_signer as u8,
                    metadata.is_writable as u8,
                    metadata.executable as u8
                ]
            );
            assert_eq!(
                memory.read_bytes(record + 8, 32).unwrap(),
                metadata.pubkey.as_ref()
            );
            assert_eq!(
                memory.read_bytes(record + 40, 32).unwrap(),
                account.owner.as_ref()
            );
            assert_eq!(memory.read_u64(record + 72).unwrap(), account.lamports);
            assert_eq!(
                memory.read_u64(record + 80).unwrap(),
                account.data.len() as u64
            );
            assert_eq!(
                memory.read_bytes(record + 88, account.data.len()).unwrap(),
                account.data
            );
            let rent = (record + 88 + account.data.len() as u64 + 10_240).next_multiple_of(8);
            assert_eq!(memory.read_u64(rent).unwrap(), account.rent_epoch);
            record = rent + 8;
        }
        assert_eq!(record + 8, Memory::INPUT_START + offset as u64);
        assert_eq!(memory.read_u64(record).unwrap(), 11);
        assert_eq!(
            memory
                .read_bytes(Memory::INPUT_START + offset as u64, 11)
                .unwrap(),
            b"instruction"
        );
        let missing = [AccountMeta::new_readonly(OTHER, false)];
        assert!(
            matches!(serialize_parameters_with_metadata(&accounts, &missing, &[], &PROGRAM), Err(RuntimeError::MissingAccount(message)) if message == format!("Missing account data for {OTHER}"))
        );
    }

    #[test]
    fn duplicates_keep_positions_share_addresses_and_merge_privileges_in_any_order() {
        let accounts = accounts_map(&[
            (ACCT_1, make_account(PROGRAM, 1, b"a")),
            (ACCT_2, make_account(OTHER, 2, b"bc")),
        ]);
        let weak = AccountMeta::new_readonly(ACCT_1, false);
        let signer = AccountMeta::new_readonly(ACCT_1, true);
        let writable = AccountMeta::new(ACCT_1, false);
        for first in [weak.clone(), signer.clone(), writable.clone()] {
            let metas = [
                first,
                AccountMeta::new_readonly(ACCT_2, false),
                weak.clone(),
                signer.clone(),
                writable.clone(),
            ];
            let effective = effective_account_metas(&metas);
            assert_eq!(effective.len(), 5);
            assert!(!metas[1].is_signer && !metas[1].is_writable);
            for (i, meta) in effective.iter().enumerate() {
                assert_eq!(meta.pubkey, metas[i].pubkey);
                assert_eq!(
                    (meta.is_signer, meta.is_writable),
                    if i == 1 { (false, false) } else { (true, true) }
                );
            }
            let serialized =
                serialize_parameters_with_metadata(&accounts, &metas, &[], &PROGRAM).unwrap();
            assert_eq!(serialized.pre_lens, [1, 2]);
            assert_eq!(serialized.accounts_metadata.len(), 5);
            for i in [0, 2, 3, 4] {
                let metadata = &serialized.accounts_metadata[i];
                assert_eq!(metadata.vm_addr, serialized.accounts_metadata[0].vm_addr);
                assert_eq!(metadata.pubkey, ACCT_1);
                assert_eq!(metadata.original_data_len, 1);
                assert!(metadata.is_signer && metadata.is_writable);
            }
            let duplicate_start = serialized.instruction_data_offset - 8 - 3 * 8;
            assert_eq!(
                &serialized.input[duplicate_start..duplicate_start + 24],
                &[0; 24]
            );
            let mut memory = Memory::new(serialized.input, vec![], 16, 16);
            memory
                .write_u64(serialized.accounts_metadata[2].vm_addr + 72, 777)
                .unwrap();
            assert_eq!(
                memory
                    .read_u64(serialized.accounts_metadata[4].vm_addr + 72)
                    .unwrap(),
                777
            );
        }
        assert!(effective_account_metas(&[]).is_empty());
    }

    #[test]
    fn empty_metadata_and_nonzero_duplicate_indices_match_guest_records() {
        let accounts = accounts_map(&[
            (ACCT_1, make_account(PROGRAM, 1, b"")),
            (ACCT_2, make_account(OTHER, 2, b"data")),
        ]);
        let empty = serialize_parameters_with_metadata(&accounts, &[], &[], &PROGRAM).unwrap();
        assert!(empty.accounts_metadata.is_empty());
        assert!(empty.pre_lens.is_empty());
        assert_eq!(empty.instruction_data_offset, 16);
        assert_eq!(&empty.input[..16], &[0; 16]);
        assert_eq!(&empty.input[16..], PROGRAM.as_ref());
        let metas = [
            AccountMeta::new_readonly(ACCT_1, false),
            AccountMeta::new_readonly(ACCT_2, false),
            AccountMeta::new(ACCT_2, true),
            AccountMeta::new_readonly(ACCT_1, true),
        ];
        let serialized =
            serialize_parameters_with_metadata(&accounts, &metas, &[], &PROGRAM).unwrap();
        let duplicate_start = serialized.instruction_data_offset - 8 - 16;
        assert_eq!(
            &serialized.input[duplicate_start..duplicate_start + 8],
            &[1, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            &serialized.input[duplicate_start + 8..duplicate_start + 16],
            &[0; 8]
        );
        let metadata = &serialized.accounts_metadata;
        assert_eq!(metadata[1].vm_addr, metadata[2].vm_addr);
        assert_eq!(metadata[0].vm_addr, metadata[3].vm_addr);
        assert_ne!(metadata[0].vm_addr, metadata[1].vm_addr);
        assert!(metadata[0].is_signer && !metadata[0].is_writable);
        assert!(metadata[1].is_signer && metadata[1].is_writable);
    }

    #[test]
    fn e2e_accounts_preserved() {
        let mut accounts = accounts_map(&[
            (ACCT_1, make_account(PROGRAM, 100, b"hello")),
            (ACCT_2, make_account(PROGRAM, 200, b"world")),
        ]);
        let metas = vec![
            AccountMeta {
                pubkey: ACCT_1,
                is_signer: false,
                is_writable: true,
            },
            AccountMeta {
                pubkey: ACCT_2,
                is_signer: false,
                is_writable: true,
            },
        ];
        let (input, pre_lens, _) =
            serialize_parameters(&accounts, &metas, b"ix", &PROGRAM).unwrap();
        deserialize_parameters(&mut accounts, &metas, &input, &pre_lens, &PROGRAM).unwrap();

        assert_eq!(accounts[&ACCT_1].lamports, 100);
        assert_eq!(accounts[&ACCT_1].data, b"hello");
        assert_eq!(accounts[&ACCT_2].lamports, 200);
        assert_eq!(accounts[&ACCT_2].data, b"world");
    }

    #[test]
    fn read_only_account_not_updated() {
        let mut accounts = accounts_map(&[(ACCT_1, make_account(PROGRAM, 100, b"data"))]);
        let metas = vec![AccountMeta {
            pubkey: ACCT_1,
            is_signer: false,
            is_writable: false,
        }];
        let (mut input, pre_lens, _) =
            serialize_parameters(&accounts, &metas, b"", &PROGRAM).unwrap();

        // Try to update lamports.
        let lamport_offset = 8 + 8 + 32 + 32;
        input[lamport_offset..lamport_offset + 8].copy_from_slice(&999u64.to_le_bytes());

        deserialize_parameters(&mut accounts, &metas, &input, &pre_lens, &PROGRAM).unwrap();
        assert_eq!(accounts[&ACCT_1].lamports, 100); // lamports unchanged
    }

    #[test]
    fn non_owner_data_change_rejected() {
        let mut accounts = accounts_map(&[(ACCT_1, make_account(OTHER, 100, b"original"))]);
        let metas = vec![AccountMeta {
            pubkey: ACCT_1,
            is_signer: false,
            is_writable: true,
        }];
        let (mut input, pre_lens, _) =
            serialize_parameters(&accounts, &metas, b"", &PROGRAM).unwrap();

        // Try modifying data.
        let data_offset = 8 + 8 + 32 + 32 + 8 + 8;
        input[data_offset..data_offset + 4].copy_from_slice(b"fake");

        let result = deserialize_parameters(&mut accounts, &metas, &input, &pre_lens, &PROGRAM);
        assert!(result.is_err());
        assert_eq!(accounts[&ACCT_1].data, b"original");
    }

    #[test]
    fn non_owner_lamport_debit_rejected() {
        let mut accounts = accounts_map(&[(ACCT_1, make_account(OTHER, 100, b""))]);
        let metas = vec![AccountMeta {
            pubkey: ACCT_1,
            is_signer: false,
            is_writable: true,
        }];
        let (mut input, pre_lens, _) =
            serialize_parameters(&accounts, &metas, b"", &PROGRAM).unwrap();

        let lamport_offset = 8 + 8 + 32 + 32;
        input[lamport_offset..lamport_offset + 8].copy_from_slice(&50u64.to_le_bytes());

        let result = deserialize_parameters(&mut accounts, &metas, &input, &pre_lens, &PROGRAM);
        assert!(result.is_err());
        assert_eq!(accounts[&ACCT_1].lamports, 100);
    }

    #[test]
    fn missing_account_errors() {
        let accounts = accounts_map(&[]);
        let metas = vec![AccountMeta {
            pubkey: ACCT_1,
            is_signer: false,
            is_writable: false,
        }];
        let result = serialize_parameters(&accounts, &metas, b"", &PROGRAM);
        assert!(result.is_err());
    }

    #[test]
    fn check_instruction_data_offset() {
        let accounts = accounts_map(&[(ACCT_1, make_account(PROGRAM, 100, b"data"))]);
        let metas = vec![AccountMeta {
            pubkey: ACCT_1,
            is_signer: false,
            is_writable: true,
        }];
        let ix_data = b"instruction";
        let (input, _, offset) =
            serialize_parameters(&accounts, &metas, ix_data, &PROGRAM).unwrap();

        // Check offset points to instruction data
        assert_eq!(&input[offset..(offset + ix_data.len())], ix_data);
    }

    #[test]
    fn check_instruction_data_offset_no_data() {
        let accounts = accounts_map(&[(ACCT_1, make_account(PROGRAM, 100, b"data"))]);
        let metas = vec![AccountMeta {
            pubkey: ACCT_1,
            is_signer: false,
            is_writable: true,
        }];
        let ix_data = b""; // no data
        let (input, _, offset) =
            serialize_parameters(&accounts, &metas, ix_data, &PROGRAM).unwrap();

        // Check offset points to program ID (since data is empty)
        assert_eq!(&input[offset..offset + 32], PROGRAM.as_ref());
    }
}
