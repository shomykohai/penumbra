/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/
use crate::da::NOOP_PROGRESS;
use crate::storage::gpt::GPT_SIZE;
use crate::{DownloadProtocol, Gpt, MtkPort, Partition, Storage, StorageKind};

pub(super) fn get_aux_gpt_parts(storage: &StorageKind) -> [Partition; 2] {
    let pl1_size = storage.get_pl1_size();
    let pl1_part = storage.get_pl_part1();
    let pl2_size = storage.get_pl2_size();
    let pl2_part = storage.get_pl_part2();

    [
        Partition::new("preloader", pl1_size, 0, pl1_part),
        Partition::new("preloader_backup", pl2_size, 0, pl2_part),
    ]
}

pub(super) fn add_gpt_parts(storage: &StorageKind, parts: Vec<Partition>) -> Vec<Partition> {
    let user_section = storage.get_user_part();
    let gpt_size = GPT_SIZE as u64;

    let mut wrapped = Vec::with_capacity(parts.len() + 2);

    wrapped.push(Partition::new("PGPT", gpt_size, 0, user_section));
    wrapped.extend(parts);

    if let Some(offset) = storage.get_user_size().checked_sub(gpt_size) {
        wrapped.push(Partition::new("SGPT", gpt_size, offset, user_section));
    }

    wrapped
}

pub(super) fn get_gpt_parts<P: MtkPort, D: DownloadProtocol>(
    proto: &mut D,
    port: &mut P,
    storage: &StorageKind,
) -> Vec<Partition> {
    let mut parts = Vec::new();

    for gpt_name in ["PGPT", "SGPT"] {
        let mut data = Vec::new();

        if proto.read_partition(port, gpt_name, &mut data, NOOP_PROGRESS).is_ok()
            && let Ok(gpt) = Gpt::from_bytes(&data)
        {
            parts = gpt.to_partitions(storage);

            if !parts.is_empty() {
                break;
            }
        }
    }

    add_gpt_parts(storage, parts)
}
