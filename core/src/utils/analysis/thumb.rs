/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/

use std::ops::Range;

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode, InstDecoder, Instruction, Opcode, Operand};

use super::{ArchAnalyzer, Insn, InsnKind, Insns};
use crate::utils::analysis::Arch;

pub struct Thumb2Analyzer {
    data: Box<[u8]>,
    base_addr: u64,
}

impl Thumb2Analyzer {
    pub const fn new(data: Box<[u8]>, base_addr: u64) -> Self {
        Self { data, base_addr }
    }

    fn read_u16(&self, offset: usize) -> Option<u16> {
        if offset + 1 >= self.data.len() {
            return None;
        }
        Some(u16::from_le_bytes([self.data[offset], self.data[offset + 1]]))
    }

    fn is_wide_instruction(&self, offset: usize) -> bool {
        self.read_u16(offset).is_some_and(|hw| {
            let top5 = hw >> 11;
            top5 == 0b11101 || top5 == 0b11110 || top5 == 0b11111
        })
    }

    fn instruction_size(&self, offset: usize) -> usize {
        if self.is_wide_instruction(offset) { 4 } else { 2 }
    }

    fn decode(&self, offset: usize) -> Option<Instruction> {
        let bytes = self.data.get(offset..)?;
        let mut reader = U8Reader::new(&bytes[..bytes.len().min(4)]);

        InstDecoder::armv7_thumb().decode(&mut reader).ok()
    }

    fn movw(&self, offset: usize) -> Option<(u8, u32)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOV, [Operand::Reg(rd), Operand::Imm32(imm), ..]) if inst.wide() => {
                Some((rd.number(), imm))
            }
            _ => None,
        }
    }

    fn movt(&self, offset: usize) -> Option<(u8, u32)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOVT, [Operand::Reg(rd), Operand::Imm32(imm), ..]) => Some((rd.number(), imm)),
            _ => None,
        }
    }

    fn branch(&self, offset: usize) -> Option<(Opcode, u64)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands[0]) {
            (op @ (Opcode::B | Opcode::BL | Opcode::BLX), Operand::BranchThumbOffset(imm))
                if inst.wide() && inst.condition == ConditionCode::AL =>
            {
                // In ARM, PC = current instruction + 4
                let pc = self.base_addr + offset as u64 + 4;
                let pc = if op == Opcode::BLX { pc & !3 } else { pc };

                Some((op, pc.wrapping_add(i64::from(imm).wrapping_mul(2) as u64)))
            }
            _ => None,
        }
    }

    fn encode_branch(&self, offset: usize, target: u64, hw2_op: u32) -> Option<[u8; 4]> {
        let imm = target as i64 - (self.base_addr + offset as u64 + 4) as i64;

        if imm % 2 != 0 || !(-(1 << 24)..1 << 24).contains(&imm) {
            return None;
        }

        let imm = imm as u32;
        let (s, i1, i2) = ((imm >> 24) & 1, (imm >> 23) & 1, (imm >> 22) & 1);
        let hw1 = 0xF000 | (s << 10) | ((imm >> 12) & 0x3FF);
        let hw2 = hw2_op | ((!i1 & 1) ^ s) << 13 | ((!i2 & 1) ^ s) << 11 | ((imm >> 1) & 0x7FF);

        Some([hw1 as u8, (hw1 >> 8) as u8, hw2 as u8, (hw2 >> 8) as u8])
    }

    fn mov_reg(&self, offset: usize) -> Option<(u8, u8)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOV, [Operand::Reg(rd), Operand::Reg(rm), ..]) if !inst.s() => {
                Some((rm.number(), rd.number()))
            }
            _ => None,
        }
    }

    pub fn offsets_from(&self, start: usize) -> impl Iterator<Item = usize> + '_ {
        Thumb2Offsets { analyzer: self, offset: start }
    }

    pub fn offsets_in(&self, range: std::ops::Range<usize>) -> impl Iterator<Item = usize> + '_ {
        let end = range.end;

        self.offsets_from(range.start).take_while(move |&off| off < end)
    }

    const fn pc_aligned(&self, offset: usize) -> u64 {
        (self.base_addr + offset as u64 + 4) & !3
    }

    fn adr_target(&self, offset: usize) -> Option<u64> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands) {
            (Opcode::ADR, [_, Operand::Imm32(imm), ..]) => {
                Some(self.pc_aligned(offset) + u64::from(imm))
            }
            _ => None,
        }
    }

    fn ldr_pc(&self, offset: usize) -> Option<(u8, u64)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands) {
            (
                Opcode::LDR,
                [Operand::Reg(rt), Operand::RegDerefPreindexOffset(rn, imm, add, false), ..],
            ) if rn.number() == 15 => {
                let pc = self.pc_aligned(offset);
                let imm = u64::from(imm);

                Some((rt.number(), if add { pc.wrapping_add(imm) } else { pc.wrapping_sub(imm) }))
            }
            _ => None,
        }
    }

    pub fn short_branch_target(&self, offset: usize) -> Option<u64> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands[0]) {
            (Opcode::B, Operand::BranchThumbOffset(imm))
                if !inst.wide() && inst.condition == ConditionCode::AL =>
            {
                let pc = self.base_addr + offset as u64 + 4;

                Some(pc.wrapping_add(i64::from(imm).wrapping_mul(2) as u64))
            }
            _ => None,
        }
    }

    fn branch_reg(&self, offset: usize) -> Option<(Opcode, u8)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands[0]) {
            (op @ (Opcode::BX | Opcode::BLX), Operand::Reg(rm)) => Some((op, rm.number())),
            _ => None,
        }
    }

    fn ldr_imm(&self, offset: usize) -> Option<(u8, u8, i64)> {
        let inst = self.decode(offset)?;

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

    fn movw_movt(&self, offset: usize) -> Option<(u8, u32)> {
        let (rd, lo) = self.movw(offset)?;

        self.offsets_from(offset + 4).take(16).find_map(|off| {
            let (hi_rd, hi) = self.movt(off)?;

            (hi_rd == rd).then_some((rd, (hi << 16) | lo))
        })
    }

    fn find_adr_xref(&self, target_str: &str) -> Option<usize> {
        let str_va = self.off_to_va(self.find_string(target_str)?)?;

        (0..self.data.len()).step_by(2).find(|&off| self.adr_target(off) == Some(str_va))
    }

    fn is_prologue(&self, offset: usize) -> bool {
        self.decode(offset).is_some_and(|inst| {
            matches!(
                (inst.opcode, inst.operands[0]),
                (Opcode::PUSH, Operand::RegList(list)) if list & (1 << 14) != 0
            )
        })
    }

    fn find_string(&self, target: &str) -> Option<usize> {
        let target_bytes = target.as_bytes();
        let mut with_null = target_bytes.to_vec();
        with_null.push(0);

        if let Some(pos) =
            self.data.windows(with_null.len()).position(|w| w == with_null.as_slice())
        {
            return Some(pos);
        }
        self.data.windows(target_bytes.len()).position(|w| w == target_bytes)
    }

    fn find_string_xref_inner(&self, target_str: &str) -> Option<usize> {
        let str_va = (self.base_addr + self.find_string(target_str)? as u64) as u32;

        self.offsets_from(0)
            .find(|&off| self.movw_movt(off).is_some_and(|(_, value)| value == str_va))
            .or_else(|| {
                self.offsets_from(0).find(|&off| {
                    self.ldr_pc(off).is_some_and(|(_, pool)| {
                        pool == u64::from(str_va)
                            || self
                                .va_to_off(pool)
                                .and_then(|pool| self.read_u32(pool))
                                .is_some_and(|value| value == str_va || value & !1 == str_va)
                    })
                })
            })
    }

    fn find_function_start(&self, from_offset: usize) -> Option<usize> {
        const LIMIT: usize = 0x2000;
        let end = from_offset.saturating_sub(LIMIT);
        let mut current = from_offset;

        while current >= end && current > 0 {
            if self.is_prologue(current) {
                return Some(current);
            }

            if current < 2 {
                break;
            }
            current -= 2;
        }
        None
    }
}

struct Thumb2Offsets<'a> {
    analyzer: &'a Thumb2Analyzer,
    offset: usize,
}

impl Iterator for Thumb2Offsets<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.analyzer.data.len() {
            return None;
        }
        let off = self.offset;
        let sz = self.analyzer.instruction_size(off);
        if off + sz > self.analyzer.data.len() {
            return None;
        }
        self.offset += sz;
        Some(off)
    }
}

impl ArchAnalyzer for Thumb2Analyzer {
    fn va_to_off(&self, va: u64) -> Option<usize> {
        let va_clean = va & !1;
        if va_clean < self.base_addr {
            return None;
        }

        let offset = (va_clean - self.base_addr) as usize;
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
        let (op, target) = self.branch(offset)?;

        matches!(op, Opcode::BL | Opcode::BLX).then_some(target)
    }

    fn prev_bl_from_off(&self, offset: usize) -> Option<usize> {
        self.offsets_in(offset.saturating_sub(0x40)..offset)
            .filter(|&off| self.branch(off).is_some_and(|(op, _)| op == Opcode::BL))
            .last()
    }

    fn mov_imm(&self, offset: usize) -> Option<(u8, u64)> {
        let inst = self.decode(offset)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOV, [Operand::Reg(rd), Operand::Imm32(imm), ..]) => {
                Some((rd.number(), u64::from(imm)))
            }
            _ => None,
        }
    }

    fn str_imm(&self, offset: usize) -> Option<(u8, u8, i64)> {
        let inst = self.decode(offset)?;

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

    fn str_xref(&self, target_str: &str) -> Option<usize> {
        self.find_string_xref_inner(target_str).or_else(|| self.find_adr_xref(target_str))
    }

    fn fn_from_off(&self, offset: usize) -> Option<usize> {
        self.find_function_start(offset)
    }

    fn insn(&self, offset: usize) -> Option<Insn> {
        let len = self.instruction_size(offset);
        let va = self.off_to_va(offset)?;

        if offset + len > self.data.len() {
            return None;
        }

        let kind = if let Some((op, target)) = self.branch(offset) {
            if op == Opcode::B { InsnKind::Branch(target) } else { InsnKind::Call(target) }
        } else if let Some(target) = self.short_branch_target(offset) {
            InsnKind::Branch(target)
        } else if let Some((op, rm)) = self.branch_reg(offset) {
            if op == Opcode::BX { InsnKind::BranchReg(rm) } else { InsnKind::CallReg(rm) }
        } else if let Some((rd, imm)) = self.mov_imm(offset) {
            InsnKind::MovImm { rd, imm }
        } else if let Some((rt, addr)) = self.ldr_pc(offset) {
            InsnKind::Literal { rt, addr }
        } else if let Some((rt, rn, imm)) = self.ldr_imm(offset) {
            InsnKind::Load { rt, rn, imm }
        } else if let Some((rt, rn, imm)) = self.str_imm(offset) {
            InsnKind::Store { rt, rn, imm }
        } else {
            InsnKind::Other
        };
        let rd = self.decode(offset).and_then(|inst| match (inst.opcode, inst.operands[0]) {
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

        Some(Insn { off: offset, va, len, kind, rd })
    }

    fn global(&self, offset: usize) -> Option<(u8, u64)> {
        if let Some((rt, pool)) = self.ldr_pc(offset) {
            return Some((rt, u64::from(self.read_u32(self.va_to_off(pool)?)?)));
        }

        self.movw_movt(offset).map(|(rd, value)| (rd, u64::from(value)))
    }

    fn insns(&self, range: Range<usize>) -> Insns<'_> {
        Insns::new(self, range)
    }

    fn encode_bl(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        self.encode_branch(offset, target, 0xD000)
    }

    fn encode_b(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        self.encode_branch(offset, target, 0x9000)
    }

    fn encode_ret(&self, value: u16) -> Vec<u8> {
        let mov = match value {
            0..=0xFF => (0x2000 | value).to_le_bytes().to_vec(),
            _ => {
                let hw1 = 0xF240 | (value >> 11 & 1) << 10 | value >> 12;
                let hw2 = (value >> 8 & 7) << 12 | value & 0xFF;

                [hw1.to_le_bytes(), hw2.to_le_bytes()].concat()
            }
        };

        [mov, 0x4770u16.to_le_bytes().to_vec()].concat()
    }

    fn data(&self) -> &[u8] {
        &self.data
    }

    fn arch(&self) -> Arch {
        Arch::Thumb2
    }

    fn reg_value(&self, at_offset: usize, target_reg: u8, lookback: usize) -> Option<u64> {
        let start = at_offset.saturating_sub(lookback * 4);
        let mut reg = target_reg;
        let mut off = at_offset;

        while off >= start {
            if let Some((rd, pool)) = self.ldr_pc(off)
                && rd == reg
            {
                return self.read_u32(self.va_to_off(pool)?).map(u64::from);
            }

            if let Some((rd, imm)) = self.movw(off)
                && rd == reg
            {
                return Some(u64::from(self.movw_movt(off).map_or(imm, |(_, full)| full)));
            }

            if let Some((rm, rd)) = self.mov_reg(off)
                && rd == reg
            {
                reg = rm;
            }

            if off < 2 {
                break;
            }

            off -= 2;
        }

        None
    }
}
