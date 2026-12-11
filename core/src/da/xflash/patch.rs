/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/

const EXT_LOADER: &[u8] = include_bytes!("../../../payloads/extloader_v5.bin");

use hacc::DaEntry;
use log::{debug, info, warn};
use memchr::memmem;

use crate::da::xflash::Cmd;
use crate::error::{Result, XFlashErrorKind};
use crate::exploit::DaEntryExt;
use crate::utils::analysis::{Analyzer, ArchAnalyzer, Thumb2Analyzer};
use crate::utils::hash::hash;
use crate::utils::patching::*;

pub fn patch_da(da: &mut DaEntry) -> Result<()> {
    let hash_pos = da.hash_offset();
    let hash_type = da.get_hash_type();

    patch_da2(da)?;

    if let Some(hash_pos) = hash_pos {
        let hash = hash(hash_type, da.da2_code());

        debug!("New DA1 hash: {hash:X?}");

        patch(da.da1_data_mut(), hash_pos, &hash)?;
    } else {
        warn!("Could not find DA1 hash position, skipping hash patching");
    }

    patch_da1(da)
}

pub fn patch_da1(da: &mut DaEntry) -> Result<()> {
    let data = da.da1_data_mut();

    patch_u32(data, XFlashErrorKind::DaHashMismatch as u32, 0)
        .map(|_| info!("Patched DA1 hash check"))
        .ok();
    patch_anti_rollback(data).map(|_| info!("Patched DA1 anti-rollback.")).ok();

    Ok(())
}

pub fn patch_da2(da: &mut DaEntry) -> Result<()> {
    let addr = da.da2().addr();

    debug!("Patching DA2 with VA: 0x{addr:08X}");

    let analyzer = Analyzer::Thumb2(Thumb2Analyzer::new(da.da2_data().into(), addr as u64));
    let data = da.da2_data_mut();

    patch_boot_to(data, &analyzer)?;
    patch_anti_rollback(data).map(|_| info!("Patched DA2 anti-rollback.")).ok();
    patch_da_sla(data, &analyzer)?;
    patch_sec_policy(data, &analyzer)?;
    patch_u32(data, 0x4340F003, 0x300F003)
        .map(|_| info!("Patched DA2 cmd loop error handling."))
        .ok();

    Ok(())
}

/// Disables the DA version anti-rollback check by overwriting the
/// 0xC0020053 error constant in the DA's literal pool with 0, so the
/// error-return path returns success and older DA versions are accepted.
fn patch_anti_rollback(data: &mut [u8]) -> Result<usize> {
    patch_u32(data, XFlashErrorKind::DaVersionAntiRollbackError as u32, 0)
}

/// Forces the default sec policy, and forces it to be permissive.
fn patch_sec_policy(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    const POLICY_STR: &str = "[SEC_POLICY] reached the end, use default policy";
    const POLICY: usize = 0x14;

    let data = analyzer.data();

    let default =
        memmem::find(data, b"default\0").and_then(|off| analyzer.off_to_va(off)).and_then(|va| {
            /* The policy has up to 4 names, and `default` always fills the first one only */
            let mut part_name = [0u8; 8];
            part_name[4..].copy_from_slice(&(va as u32).to_le_bytes());
            memmem::find(data, &part_name)
        });

    let (Some(lookup), Some(default)) = (analyzer.fn_from_str(POLICY_STR), default) else {
        warn!("Could not patch DA2 security policy!");
        return Ok(());
    };

    // movs r0, #0; bx lr
    patch(da, lookup, &[0x00, 0x20, 0x70, 0x47])?;
    patch(da, default + POLICY, &[0; 4])?;

    info!("Patched DA2 security policy!");

    Ok(())
}

/// Adds back the boot_to command to da2, allowing to load extensions.
/// This is needed only on DAs which build date is >= late 2023
/// On DA1, this allows to skip DA2 verification.
fn patch_boot_to(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    if let Some(boot_to) = analyzer.fn_from_str("cmd_boot_to") {
        patch(da, boot_to, EXT_LOADER)?;

        info!("Patched DA2 boot_to!");

        return Ok(());
    }

    let cmd_code = analyzer
        .str_xref("\n***10.dagent_register_commands.\n")
        .and_then(|off| analyzer.insns_from(off).calls().nth(1))
        .and_then(|va| analyzer.va_to_off(va))
        .and_then(|off| find_pattern(da, &(Cmd::SetAllInOneSig as u32).to_le_bytes(), off));

    let (Some(cmd_code), Some(aio_sig)) =
        (cmd_code, analyzer.fn_from_str("devc_set_all_in_one_signature"))
    else {
        warn!("Can't patch cmd_boot_to!");
        return Ok(());
    };

    patch(da, cmd_code, &(Cmd::BootTo as u32).to_le_bytes())?;
    patch(da, aio_sig, EXT_LOADER)?;

    info!("Patched DA to add cmd_boot_to");

    Ok(())
}

fn patch_da_sla(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    let Some(sla_status) = analyzer.str_xref("devc_get_sla_enabled_status") else {
        // If the DA doesn't have this string, it likely doesn't have SLA to begin with
        return Ok(());
    };

    let Some(target) =
        analyzer.insns_from(sla_status).calls().nth(1).and_then(|va| analyzer.va_to_off(va))
    else {
        warn!("Could not patch DA SLA!");
        return Ok(());
    };

    patch(da, target, &analyzer.encode_ret(0))?;

    info!("Patched DA2 SLA to be disabled.");

    Ok(())
}
