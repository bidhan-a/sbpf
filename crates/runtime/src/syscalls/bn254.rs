use {
    crate::config::ExecutionCost,
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
    },
    solana_bn254::{compression::prelude::*, versioned::*},
};

enum GroupOp {
    G1Add(Endianness),
    G1Mul(Endianness),
    G2Add(Endianness),
    G2Mul(Endianness),
    Pairing(Endianness),
}

pub fn sol_alt_bn128_group_op(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [op, input_addr, input_size, result_addr, _] = registers;
    let (cost, output_size, op) = match op {
        ALT_BN128_G1_ADD_BE => (
            costs.alt_bn128_addition_cost,
            ALT_BN128_G1_POINT_SIZE,
            GroupOp::G1Add(Endianness::BE),
        ),
        ALT_BN128_G1_ADD_LE => (
            costs.alt_bn128_addition_cost,
            ALT_BN128_G1_POINT_SIZE,
            GroupOp::G1Add(Endianness::LE),
        ),
        ALT_BN128_G2_ADD_BE => (
            costs.alt_bn128_g2_addition_cost,
            ALT_BN128_G2_POINT_SIZE,
            GroupOp::G2Add(Endianness::BE),
        ),
        ALT_BN128_G2_ADD_LE => (
            costs.alt_bn128_g2_addition_cost,
            ALT_BN128_G2_POINT_SIZE,
            GroupOp::G2Add(Endianness::LE),
        ),
        ALT_BN128_G1_MUL_BE => (
            costs.alt_bn128_multiplication_cost,
            ALT_BN128_G1_POINT_SIZE,
            GroupOp::G1Mul(Endianness::BE),
        ),
        ALT_BN128_G1_MUL_LE => (
            costs.alt_bn128_multiplication_cost,
            ALT_BN128_G1_POINT_SIZE,
            GroupOp::G1Mul(Endianness::LE),
        ),
        ALT_BN128_G2_MUL_BE => (
            costs.alt_bn128_g2_multiplication_cost,
            ALT_BN128_G2_POINT_SIZE,
            GroupOp::G2Mul(Endianness::BE),
        ),
        ALT_BN128_G2_MUL_LE => (
            costs.alt_bn128_g2_multiplication_cost,
            ALT_BN128_G2_POINT_SIZE,
            GroupOp::G2Mul(Endianness::LE),
        ),
        ALT_BN128_PAIRING_BE | ALT_BN128_PAIRING_LE => {
            let pairs = input_size / ALT_BN128_PAIRING_ELEMENT_SIZE as u64;
            let cost = costs
                .alt_bn128_pairing_one_pair_cost_first
                .saturating_add(
                    costs
                        .alt_bn128_pairing_one_pair_cost_other
                        .saturating_mul(pairs.saturating_sub(1)),
                )
                .saturating_add(costs.sha256_base_cost)
                .saturating_add(input_size)
                .saturating_add(ALT_BN128_PAIRING_OUTPUT_SIZE as u64);
            (
                cost,
                ALT_BN128_PAIRING_OUTPUT_SIZE,
                GroupOp::Pairing(if op == ALT_BN128_PAIRING_BE {
                    Endianness::BE
                } else {
                    Endianness::LE
                }),
            )
        }
        _ => return Err(SbpfVmError::InvalidAttribute),
    };
    compute.consume(cost)?;
    memory.check_writable(result_addr, output_size)?;
    let input_len = isize::try_from(input_size).map_err(|_| SbpfVmError::InvalidLength)?;
    let input = memory.read_bytes(input_addr, input_len as usize)?;
    let result = match op {
        GroupOp::G1Add(endian) => {
            alt_bn128_versioned_g1_addition(VersionedG1Addition::V0, input, endian)
        }
        GroupOp::G1Mul(endian) => {
            alt_bn128_versioned_g1_multiplication(VersionedG1Multiplication::V1, input, endian)
        }
        GroupOp::G2Add(endian) => {
            alt_bn128_versioned_g2_addition(VersionedG2Addition::V0, input, endian)
        }
        GroupOp::G2Mul(endian) => {
            alt_bn128_versioned_g2_multiplication(VersionedG2Multiplication::V0, input, endian)
        }
        GroupOp::Pairing(endian) => {
            alt_bn128_versioned_pairing(VersionedPairing::V1, input, endian)
        }
    };
    write_result(result, memory, result_addr)
}

enum Compression {
    G1CompressBe,
    G1CompressLe,
    G1DecompressBe,
    G1DecompressLe,
    G2CompressBe,
    G2CompressLe,
    G2DecompressBe,
    G2DecompressLe,
}

pub fn sol_alt_bn128_compression(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [op, input_addr, input_size, result_addr, _] = registers;
    let (op_cost, output_size, op) = match op {
        ALT_BN128_G1_COMPRESS_BE => (
            costs.alt_bn128_g1_compress,
            ALT_BN128_G1_COMPRESSED_POINT_SIZE,
            Compression::G1CompressBe,
        ),
        ALT_BN128_G1_COMPRESS_LE => (
            costs.alt_bn128_g1_compress,
            ALT_BN128_G1_COMPRESSED_POINT_SIZE,
            Compression::G1CompressLe,
        ),
        ALT_BN128_G1_DECOMPRESS_BE => (
            costs.alt_bn128_g1_decompress,
            ALT_BN128_G1_POINT_SIZE,
            Compression::G1DecompressBe,
        ),
        ALT_BN128_G1_DECOMPRESS_LE => (
            costs.alt_bn128_g1_decompress,
            ALT_BN128_G1_POINT_SIZE,
            Compression::G1DecompressLe,
        ),
        ALT_BN128_G2_COMPRESS_BE => (
            costs.alt_bn128_g2_compress,
            ALT_BN128_G2_COMPRESSED_POINT_SIZE,
            Compression::G2CompressBe,
        ),
        ALT_BN128_G2_COMPRESS_LE => (
            costs.alt_bn128_g2_compress,
            ALT_BN128_G2_COMPRESSED_POINT_SIZE,
            Compression::G2CompressLe,
        ),
        ALT_BN128_G2_DECOMPRESS_BE => (
            costs.alt_bn128_g2_decompress,
            ALT_BN128_G2_POINT_SIZE,
            Compression::G2DecompressBe,
        ),
        ALT_BN128_G2_DECOMPRESS_LE => (
            costs.alt_bn128_g2_decompress,
            ALT_BN128_G2_POINT_SIZE,
            Compression::G2DecompressLe,
        ),
        _ => return Err(SbpfVmError::InvalidAttribute),
    };
    compute.consume(costs.syscall_base_cost.saturating_add(op_cost))?;
    memory.check_writable(result_addr, output_size)?;
    let input_len = isize::try_from(input_size).map_err(|_| SbpfVmError::InvalidLength)?;
    let input = memory.read_bytes(input_addr, input_len as usize)?;
    match op {
        Compression::G1CompressBe => {
            write_result(alt_bn128_g1_compress_be(input), memory, result_addr)
        }
        Compression::G1CompressLe => {
            write_result(alt_bn128_g1_compress_le(input), memory, result_addr)
        }
        Compression::G1DecompressBe => {
            write_result(alt_bn128_g1_decompress_be(input), memory, result_addr)
        }
        Compression::G1DecompressLe => {
            write_result(alt_bn128_g1_decompress_le(input), memory, result_addr)
        }
        Compression::G2CompressBe => {
            write_result(alt_bn128_g2_compress_be(input), memory, result_addr)
        }
        Compression::G2CompressLe => {
            write_result(alt_bn128_g2_compress_le(input), memory, result_addr)
        }
        Compression::G2DecompressBe => {
            write_result(alt_bn128_g2_decompress_be(input), memory, result_addr)
        }
        Compression::G2DecompressLe => {
            write_result(alt_bn128_g2_decompress_le(input), memory, result_addr)
        }
    }
}

fn write_result<T: AsRef<[u8]>, E>(
    result: Result<T, E>,
    memory: &mut Memory,
    addr: u64,
) -> SbpfVmResult<u64> {
    let Ok(bytes) = result else {
        return Ok(1);
    };
    memory.write_bytes(addr, bytes.as_ref())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::syscalls::tests::test_helpers::{costs, make_memory, meter},
    };

    const INPUT: u64 = Memory::HEAP_START;
    const OUTPUT: u64 = INPUT + 4_096;

    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }

    fn g1() -> Vec<u8> {
        let mut p = vec![0; 64];
        p[31] = 1;
        p[63] = 2;
        p
    }

    fn g1_double() -> Vec<u8> {
        // EIP-196 curve y^2=x^3+3, independently doubled generator (1,2).
        hex(concat!(
            "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3",
            "15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4"
        ))
    }

    fn g2() -> Vec<u8> {
        // EIP-197 standard generator, BE coefficient order x1,x0,y1,y0.
        [
            "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
            "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
            "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
            "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
        ]
        .iter()
        .flat_map(|s| hex(s))
        .collect()
    }

    fn encoded(mut p: Vec<u8>, le: bool, chunk: usize) -> Vec<u8> {
        if le {
            for part in p.chunks_exact_mut(chunk) {
                part.reverse();
            }
        }
        p
    }

    fn check(
        compression: bool,
        op: u64,
        input: &[u8],
        expected: Option<&[u8]>,
        output_len: usize,
        charge: u64,
    ) {
        let mut memory = make_memory();
        memory.write_bytes(INPUT, input).unwrap();
        memory
            .write_bytes(OUTPUT - 1, &vec![0xa5; output_len + 2])
            .unwrap();
        let compute = meter(charge);
        let call = if compression {
            sol_alt_bn128_compression
        } else {
            sol_alt_bn128_group_op
        };
        let result = call(
            [
                op,
                if input.is_empty() { u64::MAX } else { INPUT },
                input.len() as u64,
                OUTPUT,
                u64::MAX,
            ],
            &mut memory,
            &compute,
            &costs(),
        )
        .unwrap();
        assert_eq!(
            result,
            u64::from(expected.is_none()),
            "compression={compression}, op={op}, len={}",
            input.len()
        );
        assert_eq!(compute.get_consumed(), charge);
        assert_eq!(
            memory.read_bytes(OUTPUT, output_len).unwrap(),
            expected.unwrap_or(&vec![0xa5; output_len])
        );
        assert_eq!(memory.read_u8(OUTPUT - 1).unwrap(), 0xa5);
        assert_eq!(memory.read_u8(OUTPUT + output_len as u64).unwrap(), 0xa5);
    }

    #[test]
    fn group_known_answers_all_ten_operations() {
        for le in [false, true] {
            let flag = if le { 128 } else { 0 };
            let p = encoded(g1(), le, 32);
            let double = encoded(g1_double(), le, 32);
            check(
                false,
                ALT_BN128_G1_ADD_BE | flag,
                &[p.clone(), p.clone()].concat(),
                Some(&double),
                64,
                334,
            );
            let mut scalar = vec![0; 32];
            scalar[if le { 0 } else { 31 }] = 2;
            check(
                false,
                ALT_BN128_G1_MUL_BE | flag,
                &[p, scalar.clone()].concat(),
                Some(&double),
                64,
                3_840,
            );
            let q = encoded(g2(), le, 64);
            // Independently doubled the EIP-197 generator in Fp2 (u^2=-1).
            let q_double = encoded(
                hex(concat!(
                    "203e205db4f19b37b60121b83a7333706db86431c6d835849957ed8c3928ad79",
                    "27dc7234fd11d3e8c36c59277c3e6f149d5cd3cfa9a62aee49f8130962b4b3b9",
                    "195e8aa5b7827463722b8c153931579d3505566b4edf48d498e185f0509de152",
                    "04bb53b8977e5f92a0bc372742c4830944a59b4fe6b1c0466e2a6dad122b5d2e"
                )),
                le,
                64,
            );
            check(
                false,
                ALT_BN128_G2_ADD_BE | flag,
                &[q.clone(), q.clone()].concat(),
                Some(&q_double),
                128,
                535,
            );
            check(
                false,
                ALT_BN128_G2_MUL_BE | flag,
                &[q.clone(), scalar].concat(),
                Some(&q_double),
                128,
                15_670,
            );
            let pair = [encoded(g1(), le, 32), q].concat();
            check(
                false,
                ALT_BN128_PAIRING_BE | flag,
                &pair,
                Some(&[0; 32]),
                32,
                36_673,
            );
        }
    }

    #[test]
    fn group_versioned_lengths_padding_and_malformed_points() {
        for (op, full, out, charge) in [
            (0, 128, 64, 334),
            (2, 96, 64, 3_840),
            (4, 256, 128, 535),
            (6, 160, 128, 15_670),
        ] {
            for le in [false, true] {
                let op = op | if le { 128 } else { 0 };
                for len in [0, full - 1, full, full + 1, 128.max(full + 1)] {
                    let valid = len == full || (!le && op <= 2 && len < full);
                    check(
                        false,
                        op,
                        &vec![0; len],
                        valid.then_some(vec![0; out]).as_deref(),
                        out,
                        charge,
                    );
                }
                check(false, op, &vec![0xff; full], None, out, charge);
            }
        }
        check(false, ALT_BN128_G1_ADD_BE, &g1(), Some(&g1()), 64, 334);
    }

    #[test]
    fn pairing_empty_multiple_pairs_and_v1_length_check() {
        for le in [false, true] {
            let op = if le {
                ALT_BN128_PAIRING_LE
            } else {
                ALT_BN128_PAIRING_BE
            };
            let mut one = [0; 32];
            one[if le { 0 } else { 31 }] = 1;
            check(false, op, &[], Some(&one), 32, 36_481);
            let p = g1();
            let mut negative = p.clone();
            negative[32..].copy_from_slice(&hex(
                "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45",
            ));
            let pairs = [
                encoded(p, le, 32),
                encoded(g2(), le, 64),
                encoded(negative, le, 32),
                encoded(g2(), le, 64),
            ]
            .concat();
            check(false, op, &pairs, Some(&one), 32, 48_986);
            for len in [1, 191, 193, 383] {
                let charge = 36_481 + 12_121 * ((len as u64 / 192).saturating_sub(1)) + len as u64;
                check(false, op, &vec![0; len], None, 32, charge);
            }
        }
    }

    #[test]
    fn compression_known_nonzero_and_zero_points_all_eight_variants() {
        for le in [false, true] {
            let flag = if le { 128 } else { 0 };
            // Ark compressed format: x plus lexicographic y-sign flag.
            let compressed_g1 = encoded(g1()[..32].to_vec(), le, 32);
            let compressed_g2 = encoded(g2()[..64].to_vec(), le, 64);
            for (op, point, compressed, compress_charge, decompress_charge) in [
                (0, encoded(g1(), le, 32), compressed_g1, 130, 498),
                (2, encoded(g2(), le, 64), compressed_g2, 186, 13_710),
            ] {
                check(
                    true,
                    op | flag,
                    &point,
                    Some(&compressed),
                    compressed.len(),
                    compress_charge,
                );
                check(
                    true,
                    (op + 1) | flag,
                    &compressed,
                    Some(&point),
                    point.len(),
                    decompress_charge,
                );
                check(
                    true,
                    op | flag,
                    &vec![0; point.len()],
                    Some(&vec![0; compressed.len()]),
                    compressed.len(),
                    compress_charge,
                );
                check(
                    true,
                    (op + 1) | flag,
                    &vec![0; compressed.len()],
                    Some(&vec![0; point.len()]),
                    point.len(),
                    decompress_charge,
                );
                for (operation, len, out, charge) in [
                    (op, point.len(), compressed.len(), compress_charge),
                    (op + 1, compressed.len(), point.len(), decompress_charge),
                ] {
                    for input in [vec![0; len - 1], vec![0; len + 1], vec![0xff; len]] {
                        check(true, operation | flag, &input, None, out, charge);
                    }
                }
            }
        }
    }

    #[test]
    fn selection_charge_output_length_and_input_validation_order() {
        for compression in [false, true] {
            let call = if compression {
                sol_alt_bn128_compression
            } else {
                sol_alt_bn128_group_op
            };
            for op in if compression {
                vec![4, 127, 132, u64::MAX]
            } else {
                vec![1, 5, 129, 133, u64::MAX]
            } {
                let mut memory = make_memory();
                let compute = meter(0);
                assert!(matches!(
                    call(
                        [op, u64::MAX, u64::MAX, u64::MAX, 0],
                        &mut memory,
                        &compute,
                        &costs()
                    ),
                    Err(SbpfVmError::InvalidAttribute)
                ));
                assert_eq!(compute.get_consumed(), 0);
            }
            let charge = if compression { 130 } else { 334 };
            for case in 0..7 {
                let mut memory = Memory::new(vec![], vec![0xa5; 128], 4096, 65_536);
                let compute = meter(if case == 0 { charge - 1 } else { charge });
                let output = match case {
                    0 | 1 => 0,
                    5 => u64::MAX,
                    6 => INPUT + 65_535,
                    _ => OUTPUT,
                };
                let size = if case <= 2 { u64::MAX } else { 64 };
                let input = if case == 4 { INPUT + 65_535 } else { u64::MAX };
                memory.write_bytes(OUTPUT, &[0xa5; 128]).unwrap();
                let error =
                    call([0, input, size, output, 0], &mut memory, &compute, &costs()).unwrap_err();
                match case {
                    0 => assert!(matches!(error, SbpfVmError::ComputeBudgetExceeded { .. })),
                    1 => assert!(matches!(error, SbpfVmError::InvalidMemoryAccess(0))),
                    2 => assert!(matches!(error, SbpfVmError::InvalidLength)),
                    _ => assert!(matches!(error, SbpfVmError::MemoryOutOfBounds(..))),
                }
                assert_eq!(compute.get_consumed(), if case == 0 { 0 } else { charge });
                assert_eq!(memory.read_bytes(OUTPUT, 128).unwrap(), &[0xa5; 128]);
            }
        }
    }
}
