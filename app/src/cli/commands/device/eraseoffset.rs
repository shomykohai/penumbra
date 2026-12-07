/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/

use anyhow::Result;
use clap::Args;
use clap_num::maybe_hex;
use log::info;
use penumbra::{Device, MtkPort, Storage};

use crate::cli::DeviceCommand;
use crate::cli::common::{CONN_DA, CommandMetadata};
use crate::cli::helpers::AntumbraProgress;
use crate::cli::state::PersistedDeviceState;

#[derive(Args, Debug)]
pub struct EraseOffArgs {
    /// The address to erase from.
    #[clap(value_parser=maybe_hex::<u64>)]
    pub address: u64,
    /// The number of bytes to erase.
    #[clap(value_parser=maybe_hex::<u64>)]
    pub length: u64,
}

impl CommandMetadata for EraseOffArgs {
    fn visible_aliases() -> &'static [&'static str] {
        &["eo"]
    }

    fn about() -> &'static str {
        "Erase the device flash from the specific offset."
    }

    fn long_about() -> &'static str {
        "Erase the device flash from the specified offset and length."
    }
}

impl DeviceCommand for EraseOffArgs {
    fn run<P: MtkPort>(&self, dev: &mut Device<P>, state: &mut PersistedDeviceState) -> Result<()> {
        dev.enter_da_mode()?;

        state.connection_type = CONN_DA;
        state.flash_mode = 1;

        let user_section = dev.get_storage().unwrap().get_user_part();

        let pb = AntumbraProgress::new(self.length);

        let mut progress_callback = pb.get_callback("Erasing...", "Erase complete!");

        info!("Erasing flash at address {:#X} with size 0x{:X}", self.address, self.length);

        if let Err(e) =
            dev.erase_offset(self.address, self.length, user_section, &mut progress_callback)
        {
            pb.abandon("Erase failed!");
            Err(e)?;
        };

        info!("Flash erase completed, {:#X} bytes erased.", self.length,);

        Ok(())
    }
}
