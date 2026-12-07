/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
use std::env;
use std::fs::{read, rename, write};
use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct PersistedDeviceState {
    pub da_file_path: Option<String>,
    pub location: Option<String>,
    pub soc_id: [u8; 32],
    pub meid: [u8; 16],
    pub hw_code: u16,
    pub hw_subcode: u16,
    pub hw_ver: u16,
    pub sw_ver: u16,
    pub target_config: u32,
    pub connection_type: u8,
    pub flash_mode: u8,
    pub usb_log: bool,
}

impl PersistedDeviceState {
    fn path() -> PathBuf {
        let user = env::var("USER").or_else(|_| env::var("USERNAME")).unwrap_or_default();
        let user: String = user.chars().filter(char::is_ascii_alphanumeric).collect();

        env::temp_dir().join(format!(".antumbra_state_{user}"))
    }

    /// Loads the state from the `.antumbra_state` file.
    /// Returns default state if file doesn't exist or parsing fails.
    pub fn load() -> Self {
        read(Self::path())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default()
    }

    /// Saves the current state to the `.antumbra_state` file.
    pub fn save(&self) -> Result<()> {
        let json = serde_json::to_vec_pretty(self)?;
        let path = Self::path();
        let tmp = path.with_extension("tmp");

        write(&tmp, json)?;
        rename(&tmp, &path)?;

        Ok(())
    }

    /// Resets the current state.
    pub fn reset(&mut self) {
        *self = Self {
            da_file_path: self.da_file_path.take(),
            usb_log: self.usb_log,
            ..Self::default()
        };
    }
}
