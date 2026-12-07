/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/
use std::fmt::{self, Display};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortLocation {
    pub bus: u32,
    pub ports: [u8; Self::MAX_PORTS],
    pub session: Option<u64>,
}

impl PortLocation {
    pub const MAX_PORTS: usize = 7;

    pub fn new(bus: u32, ports: &[u8], session: Option<u64>) -> Self {
        let mut chain = [0; Self::MAX_PORTS];
        let len = ports.len().min(Self::MAX_PORTS);
        chain[..len].copy_from_slice(&ports[..len]);

        Self { bus, ports: chain, session }
    }

    pub fn bus_id(bus: &str) -> u32 {
        bus.parse().unwrap_or_else(|_| crc32fast::hash(bus.as_bytes()))
    }
}

impl Display for PortLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}-", self.bus)?;

        for (i, port) in self.ports.iter().take_while(|&&port| port != 0).enumerate() {
            if i != 0 {
                write!(f, ".")?;
            }
            write!(f, "{port}")?;
        }

        self.session.map_or(Ok(()), |session| write!(f, "@{session:X}"))
    }
}
