use {
    crate::config::ExecutionCost,
    bytemuck::Pod,
    sbpf_vm::{
        compute::ComputeMeter,
        errors::{SbpfVmError, SbpfVmResult},
        memory::Memory,
    },
    solana_bls12_381_syscall::{self as bls, Version::V0},
    solana_curve25519::{edwards, ristretto},
    solana_define_syscall::curve_constants::*,
    solana_secp256r1::{
        Endianness,
        group::{AffinePoint, ProjectivePoint},
    },
};

#[derive(Clone, Copy)]
enum Curve {
    Edwards,
    Ristretto,
    Bls12_381G1(bls::Endianness),
    Bls12_381G2(bls::Endianness),
    Secp256r1(Endianness),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupOp {
    Add,
    Sub,
    Mul,
}

fn curve_selector(curve: u64) -> SbpfVmResult<Curve> {
    Ok(match curve {
        CURVE25519_EDWARDS => Curve::Edwards,
        CURVE25519_RISTRETTO => Curve::Ristretto,
        BLS12_381_G1_LE => Curve::Bls12_381G1(bls::Endianness::LE),
        BLS12_381_G1_BE => Curve::Bls12_381G1(bls::Endianness::BE),
        BLS12_381_G2_LE => Curve::Bls12_381G2(bls::Endianness::LE),
        BLS12_381_G2_BE => Curve::Bls12_381G2(bls::Endianness::BE),
        SECP256R1_LE => Curve::Secp256r1(Endianness::Little),
        SECP256R1_BE => Curve::Secp256r1(Endianness::Big),
        _ => return Err(SbpfVmError::InvalidAttribute),
    })
}

pub fn sol_curve_validate_point(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [curve, point, _, _, _] = registers;
    let selector = curve_selector(curve)?;
    let cost = match selector {
        Curve::Edwards => costs.curve25519_edwards_validate_point_cost,
        Curve::Ristretto => costs.curve25519_ristretto_validate_point_cost,
        Curve::Bls12_381G1(_) => costs.bls12_381_g1_validate_cost,
        Curve::Bls12_381G2(_) => costs.bls12_381_g2_validate_cost,
        Curve::Secp256r1(_) => costs.secp256r1_validate_cost,
    };
    compute.consume(cost)?;
    let valid = match selector {
        Curve::Edwards => edwards::validate_edwards(read(memory, point)?),
        Curve::Ristretto => ristretto::validate_ristretto(read(memory, point)?),
        Curve::Bls12_381G1(endian) => {
            bls::bls12_381_g1_point_validation(V0, read(memory, point)?, endian)
        }
        Curve::Bls12_381G2(endian) => {
            bls::bls12_381_g2_point_validation(V0, read(memory, point)?, endian)
        }
        Curve::Secp256r1(endian) => {
            AffinePoint::from_uncompressed(read(memory, point)?, endian).is_some()
        }
    };
    Ok(u64::from(!valid))
}

pub fn sol_curve_group_op(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [curve, op, left, right, output] = registers;
    let selector = curve_selector(curve)?;
    let op = match op {
        GROUP_OP_ADD => GroupOp::Add,
        GROUP_OP_SUB => GroupOp::Sub,
        GROUP_OP_MUL => GroupOp::Mul,
        _ => return Err(SbpfVmError::InvalidAttribute),
    };
    let (add, sub, mul) = match selector {
        Curve::Edwards => (
            costs.curve25519_edwards_add_cost,
            costs.curve25519_edwards_subtract_cost,
            costs.curve25519_edwards_multiply_cost,
        ),
        Curve::Ristretto => (
            costs.curve25519_ristretto_add_cost,
            costs.curve25519_ristretto_subtract_cost,
            costs.curve25519_ristretto_multiply_cost,
        ),
        Curve::Bls12_381G1(_) => (
            costs.bls12_381_g1_add_cost,
            costs.bls12_381_g1_subtract_cost,
            costs.bls12_381_g1_multiply_cost,
        ),
        Curve::Bls12_381G2(_) => (
            costs.bls12_381_g2_add_cost,
            costs.bls12_381_g2_subtract_cost,
            costs.bls12_381_g2_multiply_cost,
        ),
        Curve::Secp256r1(_) => (
            costs.secp256r1_add_cost,
            costs.secp256r1_subtract_cost,
            costs.secp256r1_multiply_cost,
        ),
    };
    compute.consume(match op {
        GroupOp::Add => add,
        GroupOp::Sub => sub,
        GroupOp::Mul => mul,
    })?;
    match selector {
        Curve::Edwards => {
            let result = match op {
                GroupOp::Add => edwards::add_edwards(read(memory, left)?, read(memory, right)?),
                GroupOp::Sub => {
                    edwards::subtract_edwards(read(memory, left)?, read(memory, right)?)
                }
                GroupOp::Mul => {
                    edwards::multiply_edwards(read(memory, left)?, read(memory, right)?)
                }
            };
            write_result(result, memory, output)
        }
        Curve::Ristretto => {
            let result = match op {
                GroupOp::Add => ristretto::add_ristretto(read(memory, left)?, read(memory, right)?),
                GroupOp::Sub => {
                    ristretto::subtract_ristretto(read(memory, left)?, read(memory, right)?)
                }
                GroupOp::Mul => {
                    ristretto::multiply_ristretto(read(memory, left)?, read(memory, right)?)
                }
            };
            write_result(result, memory, output)
        }
        Curve::Bls12_381G1(endian) => {
            let result = if op == GroupOp::Mul {
                // The ABI reads scalar first, although the BLS helper takes point first.
                let scalar = read(memory, left)?;
                let point = read(memory, right)?;
                bls::bls12_381_g1_multiplication(V0, point, scalar, endian)
            } else {
                let left = read(memory, left)?;
                let right = read(memory, right)?;
                if op == GroupOp::Add {
                    bls::bls12_381_g1_addition_unchecked(V0, left, right, endian)
                } else {
                    bls::bls12_381_g1_subtraction_unchecked(V0, left, right, endian)
                }
            };
            write_result(result, memory, output)
        }
        Curve::Bls12_381G2(endian) => {
            let result = if op == GroupOp::Mul {
                let scalar = read(memory, left)?;
                let point = read(memory, right)?;
                bls::bls12_381_g2_multiplication(V0, point, scalar, endian)
            } else {
                let left = read(memory, left)?;
                let right = read(memory, right)?;
                if op == GroupOp::Add {
                    bls::bls12_381_g2_addition_unchecked(V0, left, right, endian)
                } else {
                    bls::bls12_381_g2_subtraction_unchecked(V0, left, right, endian)
                }
            };
            write_result(result, memory, output)
        }
        Curve::Secp256r1(endian) => {
            let result = if op == GroupOp::Mul {
                let mut scalar: [u8; 32] = *read(memory, left)?;
                let point = read(memory, right)?;
                if endian == Endianness::Little {
                    scalar.reverse();
                }
                AffinePoint::from_uncompressed(point, endian)
                    .and_then(|p| p.to_projective().mul_scalar_vartime(scalar))
            } else {
                let left = read(memory, left)?;
                let right = read(memory, right)?;
                AffinePoint::from_uncompressed(left, endian)
                    .zip(AffinePoint::from_uncompressed(right, endian))
                    .map(|(left, right)| {
                        left.to_projective().add_mixed(if op == GroupOp::Sub {
                            -right
                        } else {
                            right
                        })
                    })
            };
            write_result(result.map(|p| p.to_uncompressed(endian)), memory, output)
        }
    }
}

pub fn sol_curve_multiscalar_mul(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [curve, scalars, points, count, output] = registers;
    if count > 512 {
        return Err(SbpfVmError::InvalidLength);
    }
    let msm_charge = |base: u64, incremental: u64| {
        base.saturating_add(incremental.saturating_mul(count.saturating_sub(1)))
    };
    match curve_selector(curve)? {
        Curve::Bls12_381G1(_) | Curve::Bls12_381G2(_) => Err(SbpfVmError::InvalidAttribute),
        Curve::Edwards => {
            compute.consume(msm_charge(
                costs.curve25519_edwards_msm_base_cost,
                costs.curve25519_edwards_msm_incremental_cost,
            ))?;
            let scalars = read_slice(memory, scalars, count)?;
            let points = read_slice(memory, points, count)?;
            write_result(
                edwards::multiscalar_multiply_edwards(scalars, points),
                memory,
                output,
            )
        }
        Curve::Ristretto => {
            compute.consume(msm_charge(
                costs.curve25519_ristretto_msm_base_cost,
                costs.curve25519_ristretto_msm_incremental_cost,
            ))?;
            let scalars = read_slice(memory, scalars, count)?;
            let points = read_slice(memory, points, count)?;
            write_result(
                ristretto::multiscalar_multiply_ristretto(scalars, points),
                memory,
                output,
            )
        }
        Curve::Secp256r1(endian) => {
            compute.consume(msm_charge(
                costs.secp256r1_msm_base_cost,
                costs.secp256r1_msm_incremental_cost,
            ))?;
            let scalar_inputs = read_slice::<[u8; 32]>(memory, scalars, count)?;
            let point_inputs = read_slice::<[u8; 64]>(memory, points, count)?;
            let mut scalars = Vec::with_capacity(count as usize);
            let mut points = Vec::with_capacity(count as usize);
            for (scalar, point) in scalar_inputs.iter().zip(point_inputs) {
                let Some(point) = AffinePoint::from_uncompressed(point, endian) else {
                    return Ok(1);
                };
                let mut scalar = *scalar;
                if endian == Endianness::Little {
                    scalar.reverse();
                }
                scalars.push(scalar);
                points.push(point);
            }
            let result = ProjectivePoint::multi_scalar_mul_vartime(&points, &scalars)
                .map(|p| p.to_uncompressed(endian));
            write_result(result, memory, output)
        }
    }
}

pub fn sol_curve_decompress(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [curve, point, output, _, _] = registers;
    match curve_selector(curve)? {
        Curve::Bls12_381G1(endian) => {
            compute.consume(costs.bls12_381_g1_decompress_cost)?;
            let result = bls::bls12_381_g1_decompress(V0, read(memory, point)?, endian);
            write_result(result, memory, output)
        }
        Curve::Bls12_381G2(endian) => {
            compute.consume(costs.bls12_381_g2_decompress_cost)?;
            let result = bls::bls12_381_g2_decompress(V0, read(memory, point)?, endian);
            write_result(result, memory, output)
        }
        Curve::Secp256r1(endian) => {
            compute.consume(costs.secp256r1_decompress_cost)?;
            let result = AffinePoint::from_compressed(read(memory, point)?, endian)
                .map(|p| p.to_uncompressed(endian));
            write_result(result, memory, output)
        }
        Curve::Edwards | Curve::Ristretto => Err(SbpfVmError::InvalidAttribute),
    }
}

pub fn sol_curve_pairing_map(
    registers: [u64; 5],
    memory: &mut Memory,
    compute: &ComputeMeter,
    costs: &ExecutionCost,
) -> SbpfVmResult<u64> {
    let [curve, count, g1, g2, output] = registers;
    if !matches!(curve, BLS12_381_LE | BLS12_381_BE) {
        return Err(SbpfVmError::InvalidAttribute);
    }
    compute.consume(
        costs.bls12_381_one_pair_cost.saturating_add(
            costs
                .bls12_381_additional_pair_cost
                .saturating_mul(count.saturating_sub(1)),
        ),
    )?;
    let g1 = read_slice(memory, g1, count)?;
    let g2 = read_slice(memory, g2, count)?;
    let result = bls::bls12_381_pairing_map(V0, g1, g2, bls_endianness(curve));
    write_result(result, memory, output)
}

// All curve POD encodings have alignment 1; these views perform no point/scalar validation.
fn read<T: Pod>(memory: &Memory, addr: u64) -> SbpfVmResult<&T> {
    bytemuck::try_from_bytes(memory.read_bytes(addr, size_of::<T>())?)
        .map_err(|_| SbpfVmError::UnalignedPointer)
}

fn read_slice<T: Pod>(memory: &Memory, addr: u64, count: u64) -> SbpfVmResult<&[T]> {
    if count == 0 {
        return Ok(&[]);
    }
    let len = isize::try_from(count.saturating_mul(size_of::<T>() as u64))
        .map_err(|_| SbpfVmError::InvalidLength)?;
    bytemuck::try_cast_slice(memory.read_bytes(addr, len as usize)?)
        .map_err(|_| SbpfVmError::UnalignedPointer)
}

fn write_result<T: Pod>(result: Option<T>, memory: &mut Memory, addr: u64) -> SbpfVmResult<u64> {
    let Some(result) = result else {
        return Ok(1);
    };
    memory.write_bytes(addr, bytemuck::bytes_of(&result))?;
    Ok(0)
}

fn bls_endianness(curve: u64) -> bls::Endianness {
    if matches!(curve, BLS12_381_LE | BLS12_381_G1_LE | BLS12_381_G2_LE) {
        bls::Endianness::LE
    } else {
        bls::Endianness::BE
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::syscalls::tests::test_helpers::{costs, make_memory, meter},
    };

    const LEFT: u64 = Memory::HEAP_START + 1;
    const RIGHT: u64 = Memory::HEAP_START + 20_001;
    const OUTPUT: u64 = Memory::HEAP_START + 60_001;

    const CURVES: [u64; 8] = [
        CURVE25519_EDWARDS,
        CURVE25519_RISTRETTO,
        BLS12_381_G1_LE,
        BLS12_381_G1_BE,
        BLS12_381_G2_LE,
        BLS12_381_G2_BE,
        SECP256R1_LE,
        SECP256R1_BE,
    ];

    /// Uncompressed NIST P-256 generator, big-endian x||y.
    const P256_GENERATOR_BE: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn point_len(curve: u64) -> usize {
        match curve {
            BLS12_381_G1_LE | BLS12_381_G1_BE => 48,
            BLS12_381_G2_LE | BLS12_381_G2_BE => 96,
            SECP256R1_LE | SECP256R1_BE => 64,
            _ => 32,
        }
    }

    fn fixture(left: &[u8], right: &[u8]) -> Memory {
        let mut memory = make_memory();
        memory.write_bytes(LEFT, left).unwrap();
        memory.write_bytes(RIGHT, right).unwrap();
        memory
    }

    /// Uncompressed P256 point, with each 32-byte coordinate in the requested endianness.
    fn p256_point(little: bool) -> Vec<u8> {
        let full = hex(P256_GENERATOR_BE);
        if little {
            let mut out = full;
            out[..32].reverse();
            out[32..].reverse();
            out
        } else {
            full
        }
    }

    #[test]
    fn validate_point_covers_every_variant_and_rejects_unknown_curves() {
        for &curve in &CURVES {
            let mut memory = fixture(&vec![1; point_len(curve)], &[]);
            sol_curve_validate_point(
                [curve, LEFT, 0, 0, 0],
                &mut memory,
                &meter(1_000_000),
                &costs(),
            )
            .unwrap();
        }
        let mut memory = make_memory();
        assert!(matches!(
            sol_curve_validate_point([u64::MAX, LEFT, 0, 0, 0], &mut memory, &meter(1), &costs()),
            Err(SbpfVmError::InvalidAttribute)
        ));
    }

    #[test]
    fn group_ops_execute_every_curve_operation_combination() {
        for &curve in &CURVES {
            // P256 arms deserialize both operands; garbage points would skip the
            // arithmetic closures, so use valid generator points there.
            let operands = if matches!(curve, SECP256R1_LE | SECP256R1_BE) {
                let point = p256_point(curve == SECP256R1_LE);
                (point.clone(), point)
            } else {
                (vec![1; point_len(curve)], vec![2; point_len(curve)])
            };
            for op in [GROUP_OP_ADD, GROUP_OP_SUB, GROUP_OP_MUL] {
                let mut memory = fixture(&operands.0, &operands.1);
                sol_curve_group_op(
                    [curve, op, LEFT, RIGHT, OUTPUT],
                    &mut memory,
                    &meter(1_000_000),
                    &costs(),
                )
                .unwrap();
            }
            let mut memory = fixture(&operands.0, &operands.1);
            assert!(matches!(
                sol_curve_group_op(
                    [curve, 7, LEFT, RIGHT, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &costs()
                ),
                Err(SbpfVmError::InvalidAttribute)
            ));
        }
        let mut memory = fixture(&vec![1; 32], &vec![2; 32]);
        assert!(matches!(
            sol_curve_group_op(
                [CURVE25519_EDWARDS, GROUP_OP_ADD, LEFT, RIGHT, OUTPUT],
                &mut memory,
                &meter(0),
                &costs()
            ),
            Err(SbpfVmError::ComputeBudgetExceeded { .. })
        ));
    }

    #[test]
    fn msm_covers_supported_variants_error_paths_and_invalid_points() {
        for curve in [CURVE25519_EDWARDS, CURVE25519_RISTRETTO] {
            let mut memory = fixture(&vec![1; 32], &vec![2; 32]);
            sol_curve_multiscalar_mul(
                [curve, LEFT, RIGHT, 1, OUTPUT],
                &mut memory,
                &meter(1_000_000),
                &costs(),
            )
            .unwrap();
        }
        // Zero terms take the empty-slice early return.
        let mut memory = fixture(&[], &[]);
        sol_curve_multiscalar_mul(
            [CURVE25519_EDWARDS, LEFT, RIGHT, 0, OUTPUT],
            &mut memory,
            &meter(1_000_000),
            &costs(),
        )
        .unwrap();
        // A valid P256 point runs the multiplication in both endiannesses; an invalid point returns 1.
        let generator = hex(P256_GENERATOR_BE);
        let mut memory = fixture(&vec![1; 32], &generator);
        sol_curve_multiscalar_mul(
            [SECP256R1_BE, LEFT, RIGHT, 1, OUTPUT],
            &mut memory,
            &meter(1_000_000),
            &costs(),
        )
        .unwrap();
        let mut memory = fixture(&vec![1; 32], &p256_point(true));
        sol_curve_multiscalar_mul(
            [SECP256R1_LE, LEFT, RIGHT, 1, OUTPUT],
            &mut memory,
            &meter(1_000_000),
            &costs(),
        )
        .unwrap();
        let mut memory = fixture(&vec![1; 32], &vec![1; 64]);
        assert_eq!(
            sol_curve_multiscalar_mul(
                [SECP256R1_BE, LEFT, RIGHT, 1, OUTPUT],
                &mut memory,
                &meter(1_000_000),
                &costs()
            )
            .unwrap(),
            1
        );
        // Unsupported curves and oversized counts reject before any charge or memory access.
        let mut memory = make_memory();
        for curve in [BLS12_381_G1_BE, BLS12_381_G2_LE] {
            assert!(matches!(
                sol_curve_multiscalar_mul(
                    [curve, LEFT, RIGHT, 1, OUTPUT],
                    &mut memory,
                    &meter(1),
                    &costs()
                ),
                Err(SbpfVmError::InvalidAttribute)
            ));
        }
        assert!(matches!(
            sol_curve_multiscalar_mul(
                [CURVE25519_EDWARDS, LEFT, RIGHT, 513, OUTPUT],
                &mut memory,
                &meter(1_000_000),
                &costs()
            ),
            Err(SbpfVmError::InvalidLength)
        ));
    }

    #[test]
    fn decompress_covers_every_variant_and_rejects_unsupported_curves() {
        for &curve in &CURVES[2..] {
            let mut memory = fixture(&vec![1; point_len(curve)], &[]);
            sol_curve_decompress(
                [curve, LEFT, OUTPUT, 0, 0],
                &mut memory,
                &meter(1_000_000),
                &costs(),
            )
            .unwrap();
        }
        let mut memory = make_memory();
        for curve in [CURVE25519_EDWARDS, CURVE25519_RISTRETTO] {
            assert!(matches!(
                sol_curve_decompress(
                    [curve, LEFT, OUTPUT, 0, 0],
                    &mut memory,
                    &meter(1),
                    &costs()
                ),
                Err(SbpfVmError::InvalidAttribute)
            ));
        }
    }

    #[test]
    fn pairing_map_covers_both_endiannesses_overflow_and_rejection() {
        for curve in [BLS12_381_LE, BLS12_381_BE] {
            let mut memory = fixture(&vec![1; 48], &vec![2; 96]);
            sol_curve_pairing_map(
                [curve, 1, LEFT, RIGHT, OUTPUT],
                &mut memory,
                &meter(1_000_000),
                &costs(),
            )
            .unwrap();
        }
        let mut memory = fixture(&vec![1; 48], &vec![2; 96]);
        assert!(matches!(
            sol_curve_pairing_map(
                [BLS12_381_LE, u64::MAX, LEFT, RIGHT, OUTPUT],
                &mut memory,
                &meter(u64::MAX),
                &costs()
            ),
            Err(SbpfVmError::InvalidLength)
        ));
        let mut memory = fixture(&vec![1; 48], &vec![2; 96]);
        assert!(matches!(
            sol_curve_pairing_map(
                [CURVE25519_EDWARDS, 1, LEFT, RIGHT, OUTPUT],
                &mut memory,
                &meter(1),
                &costs()
            ),
            Err(SbpfVmError::InvalidAttribute)
        ));
    }
}
