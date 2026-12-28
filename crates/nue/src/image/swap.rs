#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapRule {
    pub min_gib: u64,
    pub max_disk_divisor: u64,
}

impl SwapRule {
    pub const WILD_VM: Self = Self {
        min_gib: 32,
        max_disk_divisor: 8,
    };

    pub fn size_gib(self, ram_gib: u64, disk_gib: u64) -> u64 {
        let disk_cap = disk_gib.checked_div(self.max_disk_divisor).unwrap_or(0);
        ram_gib.max(self.min_gib).min(disk_cap)
    }
}

#[cfg(test)]
mod tests {
    use super::SwapRule;

    #[test]
    fn sizes_swap_from_ram_with_a_floor_and_a_disk_cap() {
        for (ram_gib, disk_gib, expected) in [
            (16, 1000, 32),
            (32, 1000, 32),
            (33, 1000, 33),
            (128, 3700, 128),
            (256, 1024, 128),
            (64, 512, 64),
            (64, 511, 63),
            (16, 255, 31),
            (16, 8, 1),
            (16, 7, 0),
            (0, 1000, 32),
            (u64::MAX, u64::MAX, u64::MAX / 8),
        ] {
            assert_eq!(
                SwapRule::WILD_VM.size_gib(ram_gib, disk_gib),
                expected,
                "ram {ram_gib} disk {disk_gib}"
            );
        }
    }

    #[test]
    fn a_zero_divisor_allocates_nothing() {
        let rule = SwapRule {
            min_gib: 32,
            max_disk_divisor: 0,
        };
        assert_eq!(rule.size_gib(64, 1000), 0);
    }
}
