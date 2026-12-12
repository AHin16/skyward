use skyward_lp::erhai::{layout, mappings, SYSTEM_PARTITIONS};
use skyward_lp::{Extent, ATTR_READONLY};

#[test]
fn mounts_only_private_data_and_metadata_as_writable() {
    let sizes = SYSTEM_PARTITIONS.map(|_| 4096);
    let metadata = layout(sizes, 8 << 30, 128 << 20).unwrap();
    let maps = mappings(&metadata, metadata.block_devices[0].size).unwrap();
    assert_eq!(maps.len(), SYSTEM_PARTITIONS.len() + 2);
    assert_eq!(
        maps.iter().filter(|entry| !entry.readonly).map(|entry| entry.name).collect::<Vec<_>>(),
        ["metadata", "userdata"]
    );
}

#[test]
fn rejects_overlapping_out_of_bounds_and_writable_system_extents() {
    let sizes = SYSTEM_PARTITIONS.map(|_| 4096);
    let metadata = layout(sizes, 8 << 30, 128 << 20).unwrap();
    let capacity = metadata.block_devices[0].size;
    let mut overlapping = metadata.clone();
    overlapping.partitions[1].extents = overlapping.partitions[0].extents.clone();
    assert!(mappings(&overlapping, capacity).is_err());
    let mut outside = metadata.clone();
    outside.partitions[0].extents = vec![Extent::Linear { sectors: 8, device: 0, sector: capacity / 512 }];
    assert!(mappings(&outside, capacity).is_err());
    let mut writable = metadata.clone();
    writable.partitions[0].attributes &= !ATTR_READONLY;
    assert!(mappings(&writable, capacity).is_err());
    assert!(mappings(&metadata, capacity - 4096).is_err());
}
