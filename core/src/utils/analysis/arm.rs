/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/

use std::ops::Range;

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode, InstDecoder, Instruction, Opcode, Operand};

use super::{ArchAnalyzer, Insn, InsnKind, Insns};
use crate::utils::analysis::Arch;

pub struct ArmAnalyzer {
    data: Box<[u8]>,
    base_addr: u64,
}

impl ArmAnalyzer {
    pub const fn new(data: Box<[u8]>, base_addr: u64) -> Self {
        Self { data, base_addr }
    }

    fn decode(instr: u32) -> Option<Instruction> {
        // remove if https://github.com/iximeow/yaxpeax-arm/pull/36 ever gets merged
        if instr & 0x0E0000D0 == 0xD0 && (instr >> 12) & 0xF == 0xF {
            return None;
        }

        InstDecoder::armv7().decode(&mut U8Reader::new(&instr.to_le_bytes())).ok()
    }

    fn encode_branch(&self, offset: usize, target: u64, op: u32) -> Option<[u8; 4]> {
        let delta = target.wrapping_sub(self.off_to_va(offset)? + 8) as i64;

        if delta % 4 != 0 || !(-(1 << 25)..1 << 25).contains(&delta) {
            return None;
        }

        Some((op | (delta >> 2) as u32 & 0x00FFFFFF).to_le_bytes())
    }

    /// Decodes MOVW and MOV immediate.
    /// Returns (register, value)
    fn decode_movw(&self, instr: u32) -> Option<(u8, u32)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOV, [Operand::Reg(rd), Operand::Imm32(imm), ..]) => Some((rd.number(), imm)),
            _ => None,
        }
    }

    /// Decodes MOVT instruction.
    /// Returns (register, imm16)
    fn decode_movt(&self, instr: u32) -> Option<(u8, u32)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOVT, [Operand::Reg(rd), Operand::Imm32(imm), ..]) => Some((rd.number(), imm)),
            _ => None,
        }
    }

    fn decode_str_imm(&self, instr: u32) -> Option<(u8, u8, i64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (
                Opcode::STR,
                [Operand::Reg(rt), Operand::RegDerefPreindexOffset(rn, imm, add, false), ..],
            ) => {
                let imm = i64::from(imm);

                Some((rt.number(), rn.number(), if add { imm } else { -imm }))
            }
            _ => None,
        }
    }

    /// Decodes SUB register instruction.
    /// SUB Rd, Rn, Rm
    /// Returns (Rn, Rm, Rd)
    fn decode_sub_reg(&self, instr: u32) -> Option<(u8, u8, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::SUB, [Operand::Reg(rd), Operand::Reg(rn), Operand::Reg(rm), ..]) => {
                Some((rn.number(), rm.number(), rd.number()))
            }
            _ => None,
        }
    }

    fn decode_branch_reg(&self, instr: u32) -> Option<(Opcode, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands[0]) {
            (op @ (Opcode::BX | Opcode::BLX), Operand::Reg(rm)) => Some((op, rm.number())),
            _ => None,
        }
    }

    fn decode_ldr_imm(&self, instr: u32) -> Option<(u8, u8, i64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (
                Opcode::LDR,
                [Operand::Reg(rt), Operand::RegDerefPreindexOffset(rn, imm, add, false), ..],
            ) if rn.number() != 15 => {
                let imm = i64::from(imm);

                Some((rt.number(), rn.number(), if add { imm } else { -imm }))
            }
            _ => None,
        }
    }

    fn decode_ldr_pc(&self, instr: u32, pc: u64) -> Option<(u8, u64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (
                Opcode::LDR,
                [Operand::Reg(rd), Operand::RegDerefPreindexOffset(rn, imm, add, false), ..],
            ) if rn.number() == 15 => {
                let arm_pc = pc + 8;
                let imm = u64::from(imm);

                Some((
                    rd.number(),
                    if add { arm_pc.wrapping_add(imm) } else { arm_pc.wrapping_sub(imm) },
                ))
            }
            _ => None,
        }
    }

    fn movw_movt(&self, offset: usize) -> Option<(u8, u32)> {
        let (rd, lo) = self.decode_movw(self.read_u32(offset)?)?;

        (offset + 4..self.data.len()).step_by(4).take(16).find_map(|off| {
            let (hi_rd, hi) = self.decode_movt(self.read_u32(off)?)?;

            (hi_rd == rd).then_some((rd, (hi << 16) | lo))
        })
    }

    fn decode_branch(&self, instr: u32, pc: u64) -> Option<(Opcode, u64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands[0]) {
            (op @ (Opcode::B | Opcode::BL), Operand::BranchOffset(imm)) => {
                Some((op, pc.wrapping_add(i64::from(imm).wrapping_mul(4) as u64)))
            }
            (Opcode::BLX, Operand::BranchThumbOffset(imm)) => Some((
                Opcode::BLX,
                (pc + 8).wrapping_add(i64::from(imm).wrapping_mul(2) as u64) | 1,
            )),
            _ => None,
        }
    }

    pub fn encode_blx(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        const BLX: u32 = 0xFA000000;

        let delta = target.wrapping_sub(self.off_to_va(offset)? + 8) as u32;

        Some((BLX | (delta >> 1 & 1) << 24 | delta >> 2 & 0xFFFFFF).to_le_bytes())
    }

    fn decode_mov(&self, instr: u32) -> Option<(u8, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOV, [Operand::Reg(rd), Operand::Reg(rm), ..]) => {
                Some((rm.number(), rd.number()))
            }
            _ => None,
        }
    }

    fn is_prologue(&self, instr: u32) -> bool {
        let Some(inst) = Self::decode(instr) else { return false };

        // PUSH with LR: STMDB SP!, {..., LR}
        matches!(
            (inst.opcode, inst.condition, inst.operands),
            (Opcode::STM(false, true, false, false), ConditionCode::AL, [Operand::RegWBack(rn, true), Operand::RegList(list), ..])
                if rn.number() == 13 && list & (1 << 14) != 0
        )
    }

    fn find_string(&self, target: &str) -> Option<usize> {
        let target_bytes = target.as_bytes();
        let mut with_null = target_bytes.to_vec();
        with_null.push(0);

        if let Some(pos) =
            self.data.windows(with_null.len()).position(|window| window == with_null.as_slice())
        {
            return Some(pos);
        }
        self.data.windows(target_bytes.len()).position(|window| window == target_bytes)
    }

    fn find_string_xref_inner(&self, target_str: &str) -> Option<usize> {
        let str_off = self.find_string(target_str)?;
        let str_va = (self.base_addr + str_off as u64) as u32;

        let low16 = (str_va & 0xFFFF) as u16;
        let high16 = (str_va >> 16) as u16;

        let len = self.data.len();

        for offset in (0..len.saturating_sub(8)).step_by(4) {
            let instr1 = self.read_u32(offset)?;

            let Some((reg, imm)) = self.decode_movw(instr1) else { continue };

            if imm != u32::from(low16) {
                continue;
            }

            let end = (offset + 20 * 4).min(len);
            for lookahead_offset in (offset + 4..end).step_by(4) {
                let instr2 = self.read_u32(lookahead_offset)?;

                if self.decode_movt(instr2) == Some((reg, u32::from(high16))) {
                    return Some(offset);
                }
            }
        }

        for offset in (0..len.saturating_sub(4)).step_by(4) {
            let instr = self.read_u32(offset)?;
            let pc = self.base_addr + offset as u64;

            if let Some((_, addr)) = self.decode_ldr_pc(instr, pc)
                && addr == str_va as u64
            {
                return Some(offset);
            }
        }

        None
    }

    fn find_function_start(&self, from_offset: usize) -> Option<usize> {
        const LIMIT: usize = 0x2000;
        let end = from_offset.saturating_sub(LIMIT);
        let mut current = from_offset;

        while current >= end && current > 0 {
            if let Some(instr) = self.read_u32(current)
                && self.is_prologue(instr)
            {
                return Some(current);
            }

            if current < 4 {
                break;
            }
            current -= 4;
        }
        None
    }

    fn resolve_reg_recursive(
        &self,
        start_off: usize,
        end_limit: usize,
        target_reg: u8,
        depth: usize,
    ) -> Option<u64> {
        if depth > 10 || start_off < end_limit {
            return None;
        }

        let mut current_reg = target_reg;
        let mut known_high_16: Option<u32> = None;
        let mut off = start_off;

        while off >= end_limit {
            let Some(instr) = self.read_u32(off) else { break };
            let pc = self.base_addr + off as u64;

            if let Some((rd, imm16)) = self.decode_movt(instr)
                && rd == current_reg
            {
                known_high_16 = Some(imm16 << 16);
                if off < 4 {
                    break;
                }
                off -= 4;
                continue;
            }

            if let Some((rd, imm16)) = self.decode_movw(instr)
                && rd == current_reg
            {
                let mut val = imm16 as u64;
                if let Some(high) = known_high_16 {
                    val |= high as u64;
                }
                return Some(val);
            }

            if let Some((rn, rm, rd)) = self.decode_sub_reg(instr)
                && rd == current_reg
            {
                if off < 4 {
                    return None;
                }
                let prev_off = off - 4;

                let val_n = self.resolve_reg_recursive(prev_off, end_limit, rn, depth + 1)?;
                let val_m = self.resolve_reg_recursive(prev_off, end_limit, rm, depth + 1)?;

                let mut val = val_n.wrapping_sub(val_m);

                if let Some(high) = known_high_16 {
                    val = (val & 0xFFFF) | (high as u64);
                }
                return Some(val);
            }

            if let Some((rd, addr)) = self.decode_ldr_pc(instr, pc)
                && rd == current_reg
            {
                let pool_off = self.va_to_off(addr)?;
                let mut val = self.read_u32(pool_off)? as u64;

                if let Some(high) = known_high_16 {
                    val = (val & 0xFFFF) | (high as u64);
                }
                return Some(val);
            }

            if let Some((rm, rd)) = self.decode_mov(instr)
                && rd == current_reg
            {
                current_reg = rm;
            }

            if off < 4 {
                break;
            }
            off -= 4;
        }

        None
    }
}

impl ArchAnalyzer for ArmAnalyzer {
    fn va_to_off(&self, va: u64) -> Option<usize> {
        if va < self.base_addr {
            return None;
        }
        let offset = (va - self.base_addr) as usize;
        if offset >= self.data.len() {
            return None;
        }
        Some(offset)
    }

    fn off_to_va(&self, offset: usize) -> Option<u64> {
        if offset >= self.data.len() {
            return None;
        }
        Some(self.base_addr + offset as u64)
    }

    fn fn_from_str(&self, s: &str) -> Option<usize> {
        let xref = self.str_xref(s)?;
        self.find_function_start(xref)
    }

    fn bl_target(&self, offset: usize) -> Option<u64> {
        let instr = self.read_u32(offset)?;
        let pc = self.off_to_va(offset)?;
        self.decode_branch(instr, pc).map(|(_, target)| target)
    }

    fn prev_bl_from_off(&self, offset: usize) -> Option<usize> {
        (0..offset).step_by(4).rev().find(|&off| {
            self.read_u32(off)
                .and_then(|instr| self.decode_branch(instr, 0))
                .is_some_and(|(op, _)| matches!(op, Opcode::BL | Opcode::BLX))
        })
    }

    fn mov_imm(&self, offset: usize) -> Option<(u8, u64)> {
        let instr = self.read_u32(offset)?;

        self.decode_movw(instr).map(|(rd, imm)| (rd, u64::from(imm)))
    }

    fn str_imm(&self, offset: usize) -> Option<(u8, u8, i64)> {
        self.decode_str_imm(self.read_u32(offset)?)
    }

    fn str_xref(&self, target_str: &str) -> Option<usize> {
        self.find_string_xref_inner(target_str)
    }

    fn fn_from_off(&self, offset: usize) -> Option<usize> {
        self.find_function_start(offset)
    }

    fn insn(&self, offset: usize) -> Option<Insn> {
        let instr = self.read_u32(offset)?;
        let va = self.off_to_va(offset)?;
        let kind = if let Some((op, target)) = self.decode_branch(instr, va) {
            if op == Opcode::B { InsnKind::Branch(target) } else { InsnKind::Call(target) }
        } else if let Some((op, rm)) = self.decode_branch_reg(instr) {
            if op == Opcode::BX { InsnKind::BranchReg(rm) } else { InsnKind::CallReg(rm) }
        } else if let Some((rd, imm)) = self.decode_movw(instr) {
            InsnKind::MovImm { rd, imm: u64::from(imm) }
        } else if let Some((rt, addr)) = self.decode_ldr_pc(instr, va) {
            InsnKind::Literal { rt, addr }
        } else if let Some((rt, rn, imm)) = self.decode_ldr_imm(instr) {
            InsnKind::Load { rt, rn, imm }
        } else if let Some((rt, rn, imm)) = self.decode_str_imm(instr) {
            InsnKind::Store { rt, rn, imm }
        } else {
            InsnKind::Other
        };
        let rd = Self::decode(instr).and_then(|inst| match (inst.opcode, inst.operands[0]) {
            (
                Opcode::ADD
                | Opcode::AND
                | Opcode::EOR
                | Opcode::LDR
                | Opcode::MOV
                | Opcode::MOVT
                | Opcode::MVN
                | Opcode::ORR
                | Opcode::SUB,
                Operand::Reg(rd),
            ) => Some(rd.number()),
            _ => None,
        });

        Some(Insn { off: offset, va, len: 4, kind, rd })
    }

    fn global(&self, offset: usize) -> Option<(u8, u64)> {
        let va = self.off_to_va(offset)?;

        if let Some((rt, pool)) = self.decode_ldr_pc(self.read_u32(offset)?, va) {
            return Some((rt, u64::from(self.read_u32(self.va_to_off(pool)?)?)));
        }

        self.movw_movt(offset).map(|(rd, value)| (rd, u64::from(value)))
    }

    fn insns(&self, range: Range<usize>) -> Insns<'_> {
        Insns::new(self, range)
    }

    fn encode_bl(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        self.encode_branch(offset, target, 0xEB000000)
    }

    fn encode_b(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        self.encode_branch(offset, target, 0xEA000000)
    }

    fn encode_ret(&self, value: u16) -> Vec<u8> {
        let mov = match value {
            0..=0xFF => 0xE3A00000 | u32::from(value),
            _ => 0xE3000000 | u32::from(value >> 12) << 16 | u32::from(value & 0xFFF),
        };

        [mov, 0xE12FFF1E].iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn data(&self) -> &[u8] {
        &self.data
    }

    fn arch(&self) -> Arch {
        Arch::Arm
    }

    fn reg_value(&self, at_offset: usize, target_reg: u8, lookback: usize) -> Option<u64> {
        let start_off = at_offset.saturating_sub(4);
        let end_limit = at_offset.saturating_sub(lookback * 4);

        self.resolve_reg_recursive(start_off, end_limit, target_reg, 0)
    }
}
