/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
use std::iter::successors;
use std::ops::Range;

use hacc::DaEntry;
use log::{debug, info, warn};

use crate::Result;
use crate::exploit::{DaEntryExt, get_v6_payload};
use crate::utils::analysis::{Aarch64Analyzer, Analyzer, Arch, ArchAnalyzer, ArmAnalyzer, Insn};
use crate::utils::hash::hash;
use crate::utils::patching::*;

const EXT_LOADER: &[u8] = include_bytes!("../../../payloads/extloader_v6.bin");
const SLA_BYPASS: &[u8] = include_bytes!("../../../payloads/sla_xml.bin");

pub fn patch_da(da: &mut DaEntry) -> Result<()> {
    patch_da2(da)?;
    patch_da1(da)
}

pub fn patch_da1(da: &mut DaEntry) -> Result<()> {
    let Some(hash_pos) = da.hash_offset() else {
        warn!("Could not find DA1 hash position, skipping patching");
        return Ok(());
    };

    let hash = hash(da.get_hash_type(), da.da2_code());

    debug!("New DA1 hash: {hash:X?}");

    patch(da.da1_data_mut(), hash_pos, &hash)
}

pub fn patch_da2(da: &mut DaEntry) -> Result<()> {
    let addr = da.da2().addr() as u64;
    let data = da.da2_data();

    debug!("Patching DA2 with VA: 0x{addr:08X}");

    let analyzer = match da.arch() {
        Arch::Arm => Analyzer::Arm(ArmAnalyzer::new(data.into(), addr)),
        Arch::Aarch64 => Analyzer::Aarch64(Aarch64Analyzer::new(data.into(), addr)),
        Arch::Thumb2 => unreachable!(),
    };

    let data = da.da2_data_mut();

    patch_da_sla(data, &analyzer)?;
    patch_boot_to(data, &analyzer)?;
    patch_security(data, &analyzer)
}

pub fn patch_boot_to(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    if find_pattern(da, b"CMD:BOOT-TO", 0).is_some() {
        return Ok(());
    }

    let Some(rsc) = analyzer.fn_from_str("RSC file") else {
        warn!("Could not find RSC function to inject Ext-Loader!");
        return Ok(());
    };

    debug!("Injecting Ext-Loader to DA2 at offset 0x{rsc:X}");

    patch(da, rsc, get_v6_payload(EXT_LOADER, analyzer.arch().is_arm64()))?;
    patch_pattern_bytes(da, b"CMD:SET-RSC\0", b"CMD:BOOT-TO\0")?;

    info!("Injected Ext-Loader to DA2 successfully.");

    Ok(())
}

fn patch_security(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    patch_sec_policy(da, analyzer)?;
    patch_sbc(da, analyzer)
}

fn patch_sec_policy(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    let Some(get_policy) = analyzer
        .fn_from_str("==========security policy==========")
        .and_then(|off| analyzer.insns_from(off).calls().nth(1))
        .and_then(|va| analyzer.va_to_off(va))
        .and_then(|off| analyzer.insns_from(off).calls().next())
        .and_then(|va| analyzer.va_to_off(va))
    else {
        warn!("Could not find get_policy function to patch!");
        return Ok(());
    };

    debug!("Patching get_policy function at offset 0x{get_policy:X}");

    patch(da, get_policy, &analyzer.encode_ret(0))?;

    info!("Patched DA2 security policy!");

    Ok(())
}

fn patch_sbc(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    const SBC_LOG: &str = "[SBC] sbc_en = %d\n";

    let Some(get_sbc) = analyzer
        .fn_from_str(SBC_LOG)
        .zip(analyzer.str_xref(SBC_LOG))
        .and_then(|(start, xref)| analyzer.insns(start..xref).calls().nth(1))
        .and_then(|va| analyzer.va_to_off(va))
    else {
        warn!("Could not find SBC function to patch!");
        return Ok(());
    };

    debug!("Patching get_sbc function at offset 0x{get_sbc:X}");

    patch(da, get_sbc, &analyzer.encode_ret(0))?;

    info!("Patched SBC to be disabled!");

    Ok(())
}

fn patch_da_sla(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    const DOWNLOAD_MAGIC: u32 = 0x53434D44;
    const CMDS_MAGIC: u32 = 0x53434D45;

    if find_pattern(da, b"DA.SLA\0ENABLED", 0)
        .or_else(|| find_pattern(da, b"\0ENABLED\0", 0))
        .is_none()
    {
        return Ok(());
    }

    let fn_va = |s| analyzer.fn_from_str(s).and_then(|off| analyzer.off_to_va(off));

    let (Some(sla), Some(download), Some(reg_sec_cmds)) =
        (analyzer.fn_from_str("SEC-POLICY"), fn_va("Download host file:%s"), fn_va("CMD:REBOOT"))
    else {
        warn!("Could not patch DA SLA!");
        return Ok(());
    };

    debug!(
        "Patching DA SLA at offset 0x{sla:X}, download_ptr: 0x{download:X}, reg_sec_cmds_ptr: \
         0x{reg_sec_cmds:X}"
    );

    let mut payload = get_v6_payload(SLA_BYPASS, analyzer.arch().is_arm64()).to_vec();

    patch_u32(&mut payload, DOWNLOAD_MAGIC, download as u32)?;
    patch_u32(&mut payload, CMDS_MAGIC, reg_sec_cmds as u32)?;
    patch(da, sla, &payload)?;

    info!("Patched DA SLA to accept dummy auth.");

    Ok(())
}

pub fn find_cmd_list(da: &[u8], analyzer: &Analyzer) -> Option<u64> {
    let width = analyzer.ptr_width();
    let guard = analyzer.off_to_va(find_cmd_guard(da, analyzer)?)?.to_le_bytes();

    /* Finally, look up for the cmd list pointer (99% of the time is right before the guard
     * anyway) */
    find_pattern(da, &guard[..width], 0).and_then(|off| analyzer.off_to_va(off))
}

pub fn find_malloc(da: &[u8], analyzer: &Analyzer) -> Option<u64> {
    find_err_msg_alloc(da, analyzer)?.call_target()
}

pub fn find_err_msg(da: &[u8], analyzer: &Analyzer) -> Option<u64> {
    let call = find_err_msg_alloc(da, analyzer)?;

    analyzer.insns(call.off + 4..call.off + 16).find_map(|insn| {
        /* After calling malloc, the DA stores in r0/x0 the addr of the err msg global */
        let (_, rn, imm) = insn.store().filter(|&(rt, ..)| rt == 0)?;

        analyzer.reg_at(&insn, rn).map(|base| base.wrapping_add_signed(imm))
    })
}

pub fn find_free(analyzer: &Analyzer) -> Option<u64> {
    analyzer
        .str_xref("Unable to allocate memory for value!")
        .or_else(|| analyzer.str_xref("Unable to allocate memory for value."))
        .and_then(|off| analyzer.prev_bl_from_off(off))
        .and_then(|off| analyzer.bl_target(off))
}

fn find_cmd_guard(da: &[u8], analyzer: &Analyzer) -> Option<usize> {
    let width = analyzer.ptr_width();

    let unknown_xref = find_pattern(da, b"CMD:UNKNOWN\0", 0)
        .and_then(|off| analyzer.off_to_va(off))?
        .to_le_bytes();

    /* Find the unknown_cmd_guard struct, so then we can search for the cmd list, because of this
     * being the first element */
    successors(find_pattern(da, &unknown_xref[..width], 2 * width), |&off| {
        find_pattern(da, &unknown_xref[..width], off + 1)
    })
    .map(|off| off - 2 * width)
    /* The unknown cmd has the 'next' field set to NULL!! */
    .find(|&next| da[next..next + width].iter().all(|&byte| byte == 0))
}

fn find_err_msg_alloc(da: &[u8], analyzer: &Analyzer) -> Option<Insn> {
    const MAX_ERROR_MSG_BUF_LEN: u64 = 0x1000;
    let width = analyzer.ptr_width();

    let handle = analyzer.read_ptr(find_cmd_guard(da, analyzer)? + 4 * width)?;
    let handle = analyzer.va_to_off(handle)?;
    let unsup = analyzer.str_xref("Unsupported command.")?;

    /* Find the malloc bl */
    let alloc_in = |range: Range<usize>| {
        analyzer
            .insns(range)
            /* The DA moves 0x1000 (the size of the msg buffer) into r0/w0 */
            .filter(|insn| insn.mov_imm() == Some((0, MAX_ERROR_MSG_BUF_LEN)))
            .find_map(|mov| {
                analyzer.insns(mov.off + 4..mov.off + 16).find(|insn| insn.call_target().is_some())
            })
    };

    // Check if it's a new DA where call got inlined.
    alloc_in(handle..unsup).or_else(|| {
        // If we're here, it's an old DA! It calls clear_error_msg, and thus we need to search for
        // malloc inside there!
        let clear = analyzer.prev_bl_from_off(unsup).and_then(|bl| analyzer.bl_target_off(bl))?;
        alloc_in(clear..clear + 0x80)
    })
}
