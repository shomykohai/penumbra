/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/

use std::ops::Range;

use memchr::memmem;
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode, Operand, ShiftStyle, SizeCode};

use super::{ArchAnalyzer, Insn, InsnKind, Insns};
use crate::utils::analysis::Arch;

pub struct Aarch64Analyzer {
    data: Box<[u8]>,
    base_addr: u64,
}

impl Aarch64Analyzer {
    pub const fn new(data: Box<[u8]>, base_addr: u64) -> Self {
        Self { data, base_addr }
    }

    fn decode(instr: u32) -> Option<Instruction> {
        InstDecoder::default().decode(&mut U8Reader::new(&instr.to_le_bytes())).ok()
    }

    const fn is_sub_sp(inst: &Instruction) -> bool {
        matches!(
            (inst.opcode, inst.operands),
            (Opcode::SUB, [
                Operand::RegisterOrSP(SizeCode::X, 31),
                Operand::RegisterOrSP(SizeCode::X, 31),
                Operand::Immediate(_) | Operand::ImmShift(..),
                ..
            ])
        )
    }

    const fn is_stp_fp(inst: &Instruction, wback: bool) -> bool {
        matches!(
            (inst.opcode, inst.operands),
            (
                Opcode::STP,
                [
                    Operand::Register(SizeCode::X, 29),
                    Operand::Register(SizeCode::X, rt2),
                    Operand::RegPreIndex(31, _, w),
                    ..
                ]
            ) if w == wback && (!wback || rt2 == 30)
        )
    }

    fn encode_movz(rd: u8, imm: u16) -> u32 {
        0xD2800000 | u32::from(imm) << 5 | u32::from(rd)
    }

    fn encode_branch(&self, offset: usize, target: u64, op: u32) -> Option<[u8; 4]> {
        let delta = target.wrapping_sub(self.off_to_va(offset)?) as i64;

        if delta % 4 != 0 || !(-(1 << 27)..1 << 27).contains(&delta) {
            return None;
        }

        Some((op | (delta >> 2) as u32 & 0x03FFFFFF).to_le_bytes())
    }

    /// Decodes ADRP instruction.
    ///
    /// Returns (page_address, destination_register)
    fn decode_adrp(&self, instr: u32, pc: u64) -> Option<(u64, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::ADRP, [Operand::Register(_, rd), Operand::PCOffset(imm), ..]) => {
                Some(((pc & !0xFFF).wrapping_add(imm as u64), rd as u8))
            }
            _ => None,
        }
    }

    fn decode_adr(&self, instr: u32, pc: u64) -> Option<(u64, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::ADR, [Operand::Register(_, rd), Operand::PCOffset(imm), ..]) => {
                Some((pc.wrapping_add(imm as u64), rd as u8))
            }
            _ => None,
        }
    }

    /// Decodes ADD immediate instruction (64-bit).
    ///
    /// Returns (source_register, destination_register, immediate_value)
    fn decode_add_imm(&self, instr: u32) -> Option<(u8, u8, u32)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (
                Opcode::ADD,
                [
                    Operand::RegisterOrSP(SizeCode::X, rd),
                    Operand::RegisterOrSP(SizeCode::X, rn),
                    imm,
                    ..,
                ],
            ) => {
                let imm = match imm {
                    Operand::Immediate(imm) => imm,
                    Operand::ImmShift(imm, shift) => u32::from(imm) << shift,
                    _ => return None,
                };

                Some((rn as u8, rd as u8, imm))
            }
            _ => None,
        }
    }

    /// Decodes B and BL instructions.
    ///
    /// Returns the opcode and the target address.
    fn decode_branch(&self, instr: u32, pc: u64) -> Option<(Opcode, u64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands[0]) {
            (op @ (Opcode::B | Opcode::BL), Operand::PCOffset(imm)) => {
                Some((op, pc.wrapping_add(imm as u64)))
            }
            _ => None,
        }
    }

    fn decode_branch_reg(&self, instr: u32) -> Option<(Opcode, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands[0]) {
            (op @ (Opcode::BR | Opcode::BLR), Operand::Register(SizeCode::X, rn)) => {
                Some((op, rn as u8))
            }
            _ => None,
        }
    }

    fn decode_ldr(&self, instr: u32, pc: u64) -> Option<InsnKind> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::LDR, [Operand::Register(_, rt), Operand::RegPreIndex(rn, imm, false), ..]) => {
                Some(InsnKind::Load { rt: rt as u8, rn: rn as u8, imm: i64::from(imm) })
            }
            (Opcode::LDR, [Operand::Register(_, rt), Operand::PCOffset(imm), ..]) => {
                Some(InsnKind::Literal { rt: rt as u8, addr: pc.wrapping_add(imm as u64) })
            }
            _ => None,
        }
    }

    fn decode_movz(&self, instr: u32) -> Option<(u8, u64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::MOVZ, [Operand::Register(_, rd), Operand::ImmShift(imm, shift), ..]) => {
                Some((rd as u8, u64::from(imm) << shift))
            }
            _ => None,
        }
    }

    fn decode_str_imm(&self, instr: u32) -> Option<(u8, u8, i64)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (Opcode::STR, [Operand::Register(_, rt), Operand::RegPreIndex(rn, imm, false), ..]) => {
                Some((rt as u8, rn as u8, i64::from(imm)))
            }
            _ => None,
        }
    }

    /// Decodes MOV register instruction (ORR with XZR).
    ///
    /// Returns (source_register, destination_register)
    fn decode_mov_register(&self, instr: u32) -> Option<(u8, u8)> {
        let inst = Self::decode(instr)?;

        match (inst.opcode, inst.operands) {
            (
                Opcode::ORR,
                [
                    Operand::Register(SizeCode::X, rd),
                    Operand::Register(SizeCode::X, 31),
                    Operand::RegShift(ShiftStyle::LSL, 0, SizeCode::X, rm),
                    ..,
                ],
            ) => Some((rm as u8, rd as u8)),
            _ => None,
        }
    }

    fn find_string(&self, s: &str) -> Option<usize> {
        memmem::find(&self.data, s.as_bytes())
    }

    fn find_string_xref_inner(&self, s: &str) -> Option<usize> {
        let off = self.find_string(s)?;
        let va = self.base_addr + off as u64;
        let page = va & !0xFFF;

        for off in (0..self.data.len()).step_by(4) {
            let instr = self.read_u32(off)?;
            let pc = self.base_addr + off as u64;

            let (adrp_page, reg) = match self.decode_adrp(instr, pc) {
                Some(v) => v,
                None => continue,
            };

            if adrp_page != page {
                continue;
            }

            if let Some(add_off) = self.find_matching_add(off, reg, va) {
                return Some(add_off);
            }
        }

        (0..self.data.len()).step_by(4).find(|&off| {
            self.read_u32(off)
                .and_then(|instr| self.decode_adr(instr, self.base_addr + off as u64))
                .is_some_and(|(addr, _)| addr == va)
        })
    }

    fn find_matching_add(&self, base: usize, reg: u8, va: u64) -> Option<usize> {
        for off in (base + 4..base + 64).step_by(4) {
            let instr = self.read_u32(off)?;
            let (rn, _rd, imm) = match self.decode_add_imm(instr) {
                Some(decoded) => decoded,
                None => continue,
            };

            if rn == reg && (va & !0xFFF) + imm as u64 == va {
                return Some(off);
            }
        }
        None
    }

    fn find_function_start(&self, from: usize) -> Option<usize> {
        const LIMIT: usize = 0x5000;
        let end = from.saturating_sub(LIMIT);

        for off in (end..=from).rev().step_by(4) {
            let instr = Self::decode(self.read_u32(off)?);

            if off >= 4 {
                let prev = Self::decode(self.read_u32(off - 4)?);

                if prev.is_some_and(|prev| matches!(prev.opcode, Opcode::PACIASP | Opcode::PACIBSP))
                {
                    return Some(off - 4);
                }

                // Sub SP before STP
                if let (Some(prev), Some(instr)) = (prev, instr)
                    && Self::is_sub_sp(&prev)
                    && Self::is_stp_fp(&instr, false)
                {
                    return Some(off - 4);
                }
            }

            if instr.is_some_and(|instr| Self::is_stp_fp(&instr, true)) {
                return Some(off);
            }
        }

        None
    }

    /// Resolves the ADRP part of an ADD instruction by scanning backwards.
    fn resolve_adrp_part(&self, from: usize, limit: usize, reg: u8, imm: u32) -> Option<u64> {
        if from < limit {
            return None;
        }

        let mut off = from;

        loop {
            let instr = self.read_u32(off)?;
            let pc = self.base_addr + off as u64;

            if let Some((page, rd)) = self.decode_adrp(instr, pc)
                && rd == reg
            {
                return Some(page + imm as u64);
            }

            if off <= limit || off < 4 {
                break;
            }
            off -= 4;
        }

        None
    }
}

impl ArchAnalyzer for Aarch64Analyzer {
    fn va_to_off(&self, va: u64) -> Option<usize> {
        va.checked_sub(self.base_addr)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o < self.data.len())
    }

    fn off_to_va(&self, offset: usize) -> Option<u64> {
        if offset < self.data.len() { Some(self.base_addr + offset as u64) } else { None }
    }

    fn fn_from_str(&self, s: &str) -> Option<usize> {
        let xref = self.find_string_xref_inner(s)?;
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
                .is_some_and(|(op, _)| op == Opcode::BL)
        })
    }

    fn mov_imm(&self, offset: usize) -> Option<(u8, u64)> {
        self.decode_movz(self.read_u32(offset)?)
    }

    fn str_imm(&self, offset: usize) -> Option<(u8, u8, i64)> {
        self.decode_str_imm(self.read_u32(offset)?)
    }

    fn str_xref(&self, s: &str) -> Option<usize> {
        self.find_string_xref_inner(s)
    }

    fn fn_from_off(&self, offset: usize) -> Option<usize> {
        self.find_function_start(offset)
    }

    fn insn(&self, offset: usize) -> Option<Insn> {
        let instr = self.read_u32(offset)?;
        let va = self.off_to_va(offset)?;
        let kind = if let Some((op, target)) = self.decode_branch(instr, va) {
            if op == Opcode::BL { InsnKind::Call(target) } else { InsnKind::Branch(target) }
        } else if let Some((op, rn)) = self.decode_branch_reg(instr) {
            if op == Opcode::BLR { InsnKind::CallReg(rn) } else { InsnKind::BranchReg(rn) }
        } else if let Some((rd, imm)) = self.decode_movz(instr) {
            InsnKind::MovImm { rd, imm }
        } else if let Some(kind) = self.decode_ldr(instr, va) {
            kind
        } else if let Some((rt, rn, imm)) = self.decode_str_imm(instr) {
            InsnKind::Store { rt, rn, imm }
        } else {
            InsnKind::Other
        };
        let rd = Self::decode(instr).and_then(|inst| match (inst.opcode, inst.operands[0]) {
            (
                Opcode::ADD
                | Opcode::ADRP
                | Opcode::AND
                | Opcode::EOR
                | Opcode::LDR
                | Opcode::MOVK
                | Opcode::MOVN
                | Opcode::MOVZ
                | Opcode::ORR
                | Opcode::SUB,
                Operand::Register(_, rd) | Operand::RegisterOrSP(_, rd),
            ) => Some(rd as u8),
            _ => None,
        });

        Some(Insn { off: offset, va, len: 4, kind, rd })
    }

    fn global(&self, offset: usize) -> Option<(u8, u64)> {
        let instr = self.read_u32(offset)?;
        let pc = self.off_to_va(offset)?;

        if let Some((addr, rd)) = self.decode_adr(instr, pc) {
            return Some((rd, addr));
        }

        let (page, rd) = self.decode_adrp(instr, pc)?;

        for insn in self.insns(offset + 4..self.len()).take(16) {
            let lo = match insn.kind {
                InsnKind::Load { rn, imm, .. } | InsnKind::Store { rn, imm, .. } if rn == rd => imm,
                _ => match self.decode_add_imm(self.read_u32(insn.off)?) {
                    Some((rn, _, imm)) if rn == rd => i64::from(imm),
                    _ if insn.writes(rd) => return None,
                    _ => continue,
                },
            };

            return Some((rd, page.wrapping_add(lo as u64)));
        }

        None
    }

    fn insns(&self, range: Range<usize>) -> Insns<'_> {
        Insns::new(self, range)
    }

    fn encode_bl(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        self.encode_branch(offset, target, 0x94000000)
    }

    fn encode_b(&self, offset: usize, target: u64) -> Option<[u8; 4]> {
        self.encode_branch(offset, target, 0x14000000)
    }

    fn encode_ret(&self, value: u16) -> Vec<u8> {
        [Self::encode_movz(0, value), 0xD65F03C0].iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn data(&self) -> &[u8] {
        &self.data
    }

    fn arch(&self) -> Arch {
        Arch::Aarch64
    }

    /// Resolves the value of a register at a given offset by scanning backwards.
    fn reg_value(&self, at: usize, reg: u8, lookback: usize) -> Option<u64> {
        let start = at.saturating_sub(lookback * 4);
        let mut cur_reg = reg;

        for off in (start..=at).rev().step_by(4) {
            let instr = self.read_u32(off)?;

            if let Some((rn, rd, imm)) = self.decode_add_imm(instr)
                && rd == cur_reg
            {
                return self.resolve_adrp_part(off, start, rn, imm);
            }

            if let Some((page, rd)) = self.decode_adrp(instr, self.base_addr + off as u64)
                && rd == cur_reg
            {
                return Some(page);
            }

            if let Some((addr, rd)) = self.decode_adr(instr, self.base_addr + off as u64)
                && rd == cur_reg
            {
                return Some(addr);
            }

            if let Some((rm, rd)) = self.decode_mov_register(instr)
                && rd == cur_reg
            {
                cur_reg = rm;
            }
        }

        None
    }
}
