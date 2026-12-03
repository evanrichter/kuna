//! (kuna) Checks a [`LoadMap`] against its target and turns it into what the
//! memory-map bootstrap installs: the loader's regions in byte addresses, the
//! executable ranges the ISA paints, the volatile ranges, and the normalized
//! entries, with the handlers of its vector tables, and their names.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kuna_analysis::analyzers::entry::kuna_mapvectors::stated_table_handlers;
use kuna_sleigh::kuna_mappedimage::MappedRegion;

use crate::kuna_loadmap::{LoadMap, RegionBytes};

/// Defensive ceiling on regions in one map: large enough for SVD-derived
/// peripheral maps (each region adds one binary-search entry), while bounding
/// pathological inputs.
pub(crate) const MAX_REGIONS: usize = 1024;

/// The most slots a stated vector table may hold: the initial stack pointer,
/// 15 system exceptions and 496 interrupts.
const MAX_STATED_SLOTS: u32 = 512;

/// A checked [`LoadMap`], in byte addresses of the code space.
#[derive(Debug)]
pub(crate) struct MapPlan {
    pub(crate) regions: Vec<MappedRegion>,
    pub(crate) executable: Vec<(u64, u64)>,
    pub(crate) volatile: Vec<(u64, u64)>,
    pub(crate) entries: Vec<u64>,
    pub(crate) names: BTreeMap<u64, String>,
}

/// Check `map` against a code space of `word_size`-byte units whose highest
/// byte address is `highest`. `arm32` drops bit 0 of each entry and allows
/// vector tables, whose words `big_endian` orders.
pub(crate) fn plan(
    map: &LoadMap,
    word_size: u64,
    highest: u64,
    arm32: bool,
    big_endian: bool,
) -> Result<MapPlan, String> {
    if map.regions.is_empty() {
        return Err("a memory map needs at least one region".into());
    }
    if map.regions.len() > MAX_REGIONS {
        return Err(format!("a memory map holds at most {MAX_REGIONS} regions"));
    }
    let to_byte = |value: u64, what: &str| {
        value.checked_mul(word_size).ok_or_else(|| {
            format!("{what} 0x{value:x} overflows the target's {word_size}-byte address units")
        })
    };

    let mut regions: Vec<MappedRegion> = Vec::new();
    let mut volatile = Vec::new();
    for region in &map.regions {
        let size = region.size();
        if size == 0 {
            return Err(format!("region at 0x{:x} is empty", region.address));
        }
        let address = to_byte(region.address, "region address")?;
        let last = address
            .checked_add(size - 1)
            .filter(|&last| last <= highest)
            .ok_or_else(|| {
                format!(
                    "region at 0x{:x} lies outside the target address space",
                    region.address
                )
            })?;
        if last == u64::MAX {
            return Err(format!(
                "region at 0x{:x} ends on the last byte of the 64-bit address space, which a memory map cannot hold",
                region.address
            ));
        }
        let mapped = match &region.bytes {
            RegionBytes::Bytes(data) => {
                if region.volatile {
                    return Err(format!(
                        "region at 0x{:x} is byte-backed, so it cannot be volatile",
                        region.address
                    ));
                }
                MappedRegion::bytes(address, Arc::clone(data))
                    .writable(region.write)
                    .executable(region.execute)
            }
            RegionBytes::Zero(size) => MappedRegion::zero_filled(address, *size)
                .writable(region.write)
                .executable(region.execute),
        };
        if region.volatile {
            volatile.push((address, last - address + 1));
        }
        regions.push(mapped);
    }

    regions.sort_by_key(|region| region.address());
    for pair in regions.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if b.address() <= a.address() + (a.size() - 1) {
            return Err(format!(
                "regions at 0x{:x} and 0x{:x} overlap",
                a.address() / word_size,
                b.address() / word_size,
            ));
        }
    }

    let executable: Vec<(u64, u64)> = regions
        .iter()
        .filter(|region| region.is_executable())
        .map(|region| (region.address(), region.size()))
        .collect();
    if executable.is_empty() {
        return Err("a memory map needs at least one executable region".into());
    }

    if map.entries.is_empty() && map.vector_tables.is_empty() {
        return Err("a memory map needs at least one entry or one vector table".into());
    }
    let mut entries = Vec::new();
    let mut seen_entries: BTreeSet<u64> = BTreeSet::new();
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    let mut used_names: BTreeMap<String, u64> = BTreeMap::new();
    for entry in &map.entries {
        let units = if arm32 {
            entry.address & !1
        } else {
            entry.address
        };
        let at = to_byte(units, "entry")?;
        if !executable
            .iter()
            .any(|&(start, size)| at >= start && at - start < size)
        {
            return Err(format!(
                "entry 0x{:x} is outside every executable region",
                entry.address
            ));
        }
        if seen_entries.insert(at) {
            entries.push(at);
        }
        let Some(name) = &entry.name else { continue };
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(format!("entry 0x{:x} has an empty name", entry.address));
        }
        match names.get(&at) {
            Some(other) if other != trimmed => {
                return Err(format!(
                    "entry 0x{:x} is named both {other:?} and {trimmed:?}",
                    entry.address
                ));
            }
            Some(_) => {}
            None => {
                if let Some(&other_at) = used_names.get(trimmed) {
                    return Err(format!(
                        "entries 0x{:x} and 0x{:x} share the name {trimmed:?}",
                        other_at / word_size,
                        entry.address
                    ));
                }
                let owned = trimmed.to_string();
                used_names.insert(owned.clone(), at);
                names.insert(at, owned);
            }
        }
    }

    let in_exec = |at: u64| {
        executable
            .iter()
            .any(|&(start, size)| at >= start && at - start < size)
    };
    let mut handlers = Vec::new();
    for (i, table) in map.vector_tables.iter().enumerate() {
        let address = table.address;
        if !arm32 {
            return Err(format!(
                "vector table 0x{address:x}: only a 32-bit ARM target has Cortex-M vector tables"
            ));
        }
        if map.vector_tables[..i]
            .iter()
            .any(|other| other.address == address)
        {
            return Err(format!("two vector tables start at 0x{address:x}"));
        }
        if let Some(slots) = table.slots {
            if !(2..=MAX_STATED_SLOTS).contains(&slots) {
                return Err(format!(
                    "vector table 0x{address:x} states {slots} slots, not 2 to {MAX_STATED_SLOTS}"
                ));
            }
        }
        let at = to_byte(address, "vector table")?;
        if at % 4 != 0 {
            return Err(format!("vector table 0x{address:x} is not aligned to 4"));
        }
        let Some((region, data)) = regions.iter().find_map(|region| {
            let data = region.as_bytes()?;
            (at >= region.address() && at - region.address() < region.size())
                .then_some((region, data))
        }) else {
            return Err(format!(
                "vector table 0x{address:x} is outside every byte-backed region"
            ));
        };
        let mut data = &data[(at - region.address()) as usize..];
        if let Some(slots) = table.slots {
            data = data.get(..slots as usize * 4).ok_or_else(|| {
                format!(
                    "vector table 0x{address:x}'s {slots} slots run past the end of the region at 0x{:x}",
                    region.address() / word_size
                )
            })?;
        }
        let found = stated_table_handlers(at, data, !big_endian, &in_exec, table.slots);
        if found.first().map(|&(slot, _)| slot) != Some(1) {
            return Err(format!(
                "vector table 0x{address:x}: slot 1 holds no Thumb pointer into an executable region"
            ));
        }
        handlers.extend(found);
    }
    for (target, name) in cmsis_handler_names(&handlers) {
        if !names.contains_key(&target) && !used_names.contains_key(name) {
            used_names.insert(name.to_string(), target);
            names.insert(target, name.to_string());
        }
    }
    for &(_, target) in &handlers {
        if seen_entries.insert(target) {
            entries.push(target);
        }
    }

    Ok(MapPlan {
        regions,
        executable,
        volatile,
        entries,
        names,
    })
}

/// The CMSIS handler name of system exception `slot` (1 to 15); `None` for a
/// reserved slot or an interrupt.
fn cmsis_exception_name(slot: usize) -> Option<&'static str> {
    Some(match slot {
        1 => "Reset_Handler",
        2 => "NMI_Handler",
        3 => "HardFault_Handler",
        4 => "MemManage_Handler",
        5 => "BusFault_Handler",
        6 => "UsageFault_Handler",
        11 => "SVC_Handler",
        12 => "DebugMon_Handler",
        14 => "PendSV_Handler",
        15 => "SysTick_Handler",
        _ => return None,
    })
}

/// The CMSIS names `handlers` (every table's `(slot, target)` pairs, in map
/// order) suggest, in the same order. Slot 1's target is `Reset_Handler`
/// whatever else points at it, since reset always runs it. Another system
/// exception's target takes its name only when no other slot of any table
/// points at it: a shared default handler has no one right name.
fn cmsis_handler_names(handlers: &[(usize, u64)]) -> Vec<(u64, &'static str)> {
    let mut uses: BTreeMap<u64, usize> = BTreeMap::new();
    for &(_, target) in handlers {
        *uses.entry(target).or_default() += 1;
    }
    handlers
        .iter()
        .filter_map(|&(slot, target)| {
            let name = cmsis_exception_name(slot)?;
            (slot == 1 || uses[&target] == 1).then_some((target, name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kuna_loadmap::{LoadEntry, LoadRegion, VectorTable};

    fn map(regions: Vec<LoadRegion>, entries: &[(u64, Option<&str>)]) -> LoadMap {
        let mut map = LoadMap::new();
        for region in regions {
            map = map.region(region);
        }
        for &(address, name) in entries {
            let entry = match name {
                Some(name) => LoadEntry::new(address).named(name),
                None => LoadEntry::new(address),
            };
            map = map.entry(entry);
        }
        map
    }

    fn refusal(map: &LoadMap) -> String {
        plan(map, 1, u64::from(u32::MAX), true, false).unwrap_err()
    }

    #[test]
    fn a_thumb_entry_drops_its_low_bit_and_keeps_its_name() {
        let map = map(
            vec![LoadRegion::bytes(0x1000, [0u8; 0x100]).executable(true)],
            &[(0x1001, Some("  reset  ")), (0x1000, None)],
        );
        let plan = plan(&map, 1, u64::from(u32::MAX), true, false).unwrap();
        assert_eq!(plan.entries, vec![0x1000]);
        assert_eq!(plan.names.get(&0x1000).map(String::as_str), Some("reset"));
    }

    #[test]
    fn word_addresses_scale_to_bytes() {
        let map = map(
            vec![LoadRegion::bytes(0x100, [0u8; 0x10]).executable(true)],
            &[(0x101, None)],
        );
        let plan = plan(&map, 2, 0xffff, false, false).unwrap();
        assert_eq!(plan.regions[0].address(), 0x200);
        assert_eq!(plan.entries, vec![0x202]);
    }

    #[test]
    fn word_addressed_overlap_reports_target_units() {
        let map = map(
            vec![
                LoadRegion::bytes(0x100, [0u8; 0x10]).executable(true),
                LoadRegion::zero_filled(0x104, 4),
            ],
            &[(0x100, None)],
        );
        let err = plan(&map, 2, 0xffff, false, false).unwrap_err();
        assert!(err.contains("0x100") && err.contains("0x104"), "{err}");
    }

    #[test]
    fn refuses_region_ending_at_u64_max_and_whitespace_entry_names() {
        let top = map(
            vec![
                LoadRegion::bytes(0x1000, [0u8; 8]).executable(true),
                LoadRegion::zero_filled(u64::MAX - 3, 4),
            ],
            &[(0x1000, None)],
        );
        let err = plan(&top, 1, u64::MAX, false, false).unwrap_err();
        assert!(err.contains("last byte of the 64-bit address space"), "{err}");
        let past = map(
            vec![
                LoadRegion::bytes(0x1000, [0u8; 8]).executable(true),
                LoadRegion::zero_filled(u64::MAX - 3, 8),
            ],
            &[(0x1000, None)],
        );
        let err = plan(&past, 1, u64::MAX, false, false).unwrap_err();
        assert!(err.contains("outside the target address space"), "{err}");

        let blank = map(
            vec![LoadRegion::bytes(0x1000, [0u8; 8]).executable(true)],
            &[(0x1000, Some("   \t "))],
        );
        let err = refusal(&blank);
        assert!(err.contains("empty name"), "{err}");

        let mut at_limit = LoadMap::new()
            .region(LoadRegion::bytes(0x1000, [0u8; 4]).executable(true))
            .entry(LoadEntry::new(0x1000));
        for i in 1..MAX_REGIONS {
            at_limit = at_limit.region(LoadRegion::zero_filled(0x2000 + (i as u64) * 0x10, 4));
        }
        assert!(plan(&at_limit, 1, u64::from(u32::MAX), true, false).is_ok());
        let over_limit = at_limit.region(LoadRegion::zero_filled(0x2000 + (MAX_REGIONS as u64) * 0x10, 4));
        assert!(refusal(&over_limit).contains(&format!("at most {MAX_REGIONS}")));
    }

    #[test]
    fn refuses_what_a_map_cannot_mean() {
        let flash = || LoadRegion::bytes(0x1000, [0u8; 0x80]).executable(true);
        let cases = [
            (
                map(
                    vec![flash(), LoadRegion::zero_filled(0x107f, 4)],
                    &[(0x1000, None)],
                ),
                "overlap",
            ),
            (
                map(vec![LoadRegion::bytes(0x1000, [])], &[(0x1000, None)]),
                "is empty",
            ),
            (
                map(vec![flash()], &[(0x1080, None)]),
                "outside every executable region",
            ),
            (
                map(vec![LoadRegion::zero_filled(0, 4)], &[(0, None)]),
                "executable region",
            ),
            (map(vec![flash()], &[]), "at least one entry or one vector table"),
            (
                map(
                    vec![LoadRegion::zero_filled(0xffff_fffe, 4), flash()],
                    &[(0x1000, None)],
                ),
                "address space",
            ),
        ];
        for (map, expected) in cases {
            let err = refusal(&map);
            assert!(err.contains(expected), "{err:?} does not say {expected:?}");
        }
        let code_in_ram = map(
            vec![flash(), LoadRegion::zero_filled(0x2000, 4).executable(true)],
            &[(0x1000, None), (0x2000, Some("ramfunc"))],
        );
        let planned = plan(&code_in_ram, 1, u64::from(u32::MAX), true, false).unwrap();
        assert_eq!(planned.executable, vec![(0x1000, 0x80), (0x2000, 4)]);
        assert_eq!(planned.entries, vec![0x1000, 0x2000]);
        let volatile_flash = map(vec![flash().volatile(true)], &[(0x1000, None)]);
        assert!(refusal(&volatile_flash).contains("cannot be volatile"));
        let dup_name = map(
            vec![flash()],
            &[(0x1000, Some("init")), (0x1010, Some("init"))],
        );
        assert!(refusal(&dup_name).contains("share the name"));
        let same_entry_same_name = map(
            vec![flash()],
            &[(0x1001, Some("init")), (0x1000, Some("  init  "))],
        );
        assert!(plan(&same_entry_same_name, 1, u64::from(u32::MAX), true, false).is_ok());
    }

    fn flash_holding(words: &[(usize, u32)]) -> LoadRegion {
        let mut bytes = vec![0u8; 0x100];
        for &(at, word) in words {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        LoadRegion::bytes(0x1000, bytes).executable(true)
    }

    #[test]
    fn a_vector_table_alone_supplies_the_entries() {
        let flash = flash_holding(&[(0, 0x2000_1000), (4, 0x1041), (8, 0x1041)]);
        let map = map(vec![flash], &[]).vector_table(VectorTable::new(0x1000));
        let planned = plan(&map, 1, u64::from(u32::MAX), true, false).unwrap();
        assert_eq!(planned.entries, vec![0x1040]);
        assert_eq!(
            planned.names.get(&0x1040).map(String::as_str),
            Some("Reset_Handler"),
            "reset names its handler even when NMI shares it"
        );
        assert_eq!(planned.names.len(), 1);
        let err = plan(&map, 1, u64::from(u32::MAX), false, false).unwrap_err();
        assert!(err.contains("32-bit ARM"), "{err}");
    }

    fn two_tables() -> LoadMap {
        let flash = flash_holding(&[
            (0x00, 0x2000_1000),
            (0x04, 0x1041),
            (0x08, 0x1051),
            (0x0c, 0x1061),
            (0x80, 0x2000_1000),
            (0x84, 0x1071),
            (0x88, 0x1061),
        ]);
        map(vec![flash], &[])
            .vector_table(VectorTable::new(0x1000))
            .vector_table(VectorTable::new(0x1080))
    }

    #[test]
    fn slots_are_counted_across_every_table_and_the_first_table_names_reset() {
        let planned = plan(&two_tables(), 1, u64::from(u32::MAX), true, false).unwrap();
        let name = |at: u64| planned.names.get(&at).map(String::as_str);
        assert_eq!(name(0x1040), Some("Reset_Handler"));
        assert_eq!(name(0x1050), Some("NMI_Handler"));
        assert_eq!(
            name(0x1060),
            None,
            "HardFault in one table, NMI in the other"
        );
        assert_eq!(name(0x1070), None, "the first table took Reset_Handler");
        let mut entries = planned.entries.clone();
        entries.sort_unstable();
        assert_eq!(entries, vec![0x1040, 0x1050, 0x1060, 0x1070]);
    }

    #[test]
    fn an_entry_named_like_a_handler_keeps_the_name() {
        let map = two_tables().entry(LoadEntry::new(0x1001).named("NMI_Handler"));
        let planned = plan(&map, 1, u64::from(u32::MAX), true, false).unwrap();
        assert_eq!(planned.names.get(&0x1000).map(String::as_str), Some("NMI_Handler"));
        assert_eq!(planned.names.get(&0x1050), None);
    }

    #[test]
    fn refuses_two_tables_at_one_address() {
        let mut map = two_tables();
        map.vector_tables[1].address = 0x1000;
        let err = refusal(&map);
        assert!(err.contains("two vector tables start at 0x1000"), "{err}");
    }
}
