use anyhow::{ensure, Context, Result};

use crate::{BlockDevice, Extent, Geometry, Group, Metadata, Partition, ATTR_READONLY, SECTOR_SIZE};

pub const PACKAGE_ID: &str = "coloros-erhai-1603501";
pub const SYSTEM_PARTITIONS: [&str; 18] = [
    "system", "system_ext", "vendor", "product", "my_product", "odm", "my_engineering",
    "vendor_dlkm", "system_dlkm", "my_stock", "my_heytap", "my_carrier", "my_region",
    "my_bigball", "my_manifest", "vbmeta", "vbmeta_system", "vbmeta_vendor",
];
const DEVICE: &str = "skyward_erhai";
const ALIGNMENT: u64 = 1 << 20;
const BLOCK: u64 = 4096;
const GEOMETRY: Geometry = Geometry {
    metadata_max_size: 4096,
    metadata_slot_count: 1,
    logical_block_size: BLOCK as u32,
};

pub struct Mapping<'a> {
    pub name: &'a str,
    pub sector: u64,
    pub sectors: u64,
    pub readonly: bool,
}

fn specs() -> impl Iterator<Item = (&'static str, bool)> {
    SYSTEM_PARTITIONS.into_iter().map(|name| (name, true)).chain([("metadata", false), ("userdata", false)])
}

pub fn layout(sizes: [u64; SYSTEM_PARTITIONS.len()], userdata: u64, metadata: u64) -> Result<Metadata> {
    let mut end = ALIGNMENT;
    let mut partitions = Vec::new();
    for ((name, readonly), size) in specs().zip(sizes.into_iter().chain([metadata, userdata])) {
        ensure!(size != 0 && size.is_multiple_of(BLOCK), "{name} must fill whole {BLOCK}-byte blocks");
        let start = end.checked_next_multiple_of(ALIGNMENT).context("align partition")?;
        end = start.checked_add(size).context("partition size overflow")?;
        partitions.push(Partition {
            name: name.into(),
            attributes: if readonly { ATTR_READONLY } else { 0 },
            group: 0,
            extents: vec![Extent::Linear { sectors: size / SECTOR_SIZE, device: 0, sector: start / SECTOR_SIZE }],
        });
    }
    let result = Metadata {
        geometry: GEOMETRY,
        major_version: 10,
        minor_version: 0,
        header_flags: 0,
        partitions,
        groups: vec![Group { name: "default".into(), maximum_size: 0 }],
        block_devices: vec![BlockDevice {
            partition_name: DEVICE.into(),
            first_logical_sector: ALIGNMENT / SECTOR_SIZE,
            alignment: ALIGNMENT as u32,
            alignment_offset: 0,
            size: end,
        }],
        damaged: Vec::new(),
    };
    mappings(&result, end)?;
    Ok(result)
}

pub fn mappings(metadata: &Metadata, capacity: u64) -> Result<Vec<Mapping<'_>>> {
    let [device] = metadata.block_devices.as_slice() else {
        anyhow::bail!("the Erhai image must have one backing device");
    };
    ensure!(
        metadata.geometry == GEOMETRY && metadata.major_version == 10 && metadata.minor_version == 0
            && metadata.header_flags == 0 && device.partition_name == DEVICE
            && device.first_logical_sector == ALIGNMENT / SECTOR_SIZE
            && device.alignment == ALIGNMENT as u32 && device.alignment_offset == 0
            && device.size <= capacity && device.size.is_multiple_of(BLOCK),
        "unexpected Erhai backing image geometry"
    );
    ensure!(metadata.partitions.len() == SYSTEM_PARTITIONS.len() + 2, "unexpected Erhai partitions");
    let mut end = device.first_logical_sector;
    let mut result = Vec::new();
    for ((name, readonly), partition) in specs().zip(&metadata.partitions) {
        let expected_flags = if readonly { ATTR_READONLY } else { 0 };
        ensure!(partition.name == name && partition.attributes == expected_flags, "unexpected name or flags for {name}");
        let [Extent::Linear { sectors, device: 0, sector }] = partition.extents.as_slice() else {
            anyhow::bail!("{name} must have one extent on the private device");
        };
        ensure!(
            *sector >= end && sector.is_multiple_of(ALIGNMENT / SECTOR_SIZE)
                && *sectors != 0 && sectors.is_multiple_of(BLOCK / SECTOR_SIZE),
            "invalid or overlapping extent for {name}"
        );
        end = sector.checked_add(*sectors).context("extent overflow")?;
        ensure!(end <= device.size / SECTOR_SIZE, "{name} extends past the image");
        result.push(Mapping { name: &partition.name, sector: *sector, sectors: *sectors, readonly });
    }
    Ok(result)
}
