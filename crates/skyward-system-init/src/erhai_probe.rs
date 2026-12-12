use anyhow::{ensure, Result};

pub const ID: &str = "coloros-erhai-mount-check";
pub const FILESYSTEM: &str = "raw";
pub const BASE: [&str; 2] = ["vendor_boot", "dtbo"];
pub const STOCK_FSTAB: &str = "ae9448064898d1b25e7c2835dd6b76e4854cba265cdb89a502ca6d1ad412df6c";
pub const MOUNTS: [(&str, &str, Option<&str>); 16] = [
    ("system", "erofs", None),
    ("system_ext", "erofs", None),
    ("vendor", "erofs", None),
    ("product", "erofs", None),
    ("my_product", "erofs", None),
    ("odm", "erofs", None),
    ("my_engineering", "erofs", None),
    ("vendor_dlkm", "ext4", Some("noload")),
    ("system_dlkm", "erofs", None),
    ("my_stock", "erofs", None),
    ("my_heytap", "erofs", None),
    ("my_carrier", "erofs", None),
    ("my_region", "erofs", None),
    ("my_bigball", "erofs", None),
    ("my_manifest", "erofs", None),
    ("metadata", "f2fs", Some("norecovery")),
];

pub fn matches(id: &str, filesystem: &str) -> Result<bool> {
    if id != ID {
        return Ok(false);
    }
    ensure!(filesystem == FILESYSTEM, "Erhai mount check needs a private raw image");
    Ok(true)
}

pub fn base_matches(partition: &str, sha256: &str) -> bool {
    matches!(
        (partition, sha256),
        ("vendor_boot", "f34ed31fae42e3ffe857dd2ac9744e9a1515724378a56913056032d4e58807aa")
            | ("dtbo", "66e22d40e3ea91b7cf8887c96cfda2f81cb59ab5bb6d982f547989c90f4ac9cc")
            | ("dtbo", "8edd981d4f56f57321c2684745e9a47ad7ca16f4041e541edb2b63762f68e8f8")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_inspected_hall_cover_dtbo_and_rejects_unknown_images() {
        assert!(base_matches("dtbo", "8edd981d4f56f57321c2684745e9a47ad7ca16f4041e541edb2b63762f68e8f8"));
        assert!(base_matches("dtbo", "66e22d40e3ea91b7cf8887c96cfda2f81cb59ab5bb6d982f547989c90f4ac9cc"));
        assert!(!base_matches("dtbo", &"0".repeat(64)));
        assert!(!base_matches("vendor_boot", "8edd981d4f56f57321c2684745e9a47ad7ca16f4041e541edb2b63762f68e8f8"));
    }

    #[test]
    fn probe_is_selected_only_by_its_package_identity() {
        assert!(matches(ID, FILESYSTEM).unwrap());
        assert!(matches(ID, "ext4").is_err());
        assert!(!matches("coloros-erhai-1603501", FILESYSTEM).unwrap());
        assert!(!matches("linux", "ext4").unwrap());
    }

    #[test]
    fn journaled_filesystems_are_probed_without_replaying_recovery() {
        assert_eq!(MOUNTS.iter().filter(|(_, kind, _)| *kind != "erofs").copied().collect::<Vec<_>>(),
            [("vendor_dlkm", "ext4", Some("noload")), ("metadata", "f2fs", Some("norecovery"))]);
        assert!(!MOUNTS.iter().any(|(name, _, _)| *name == "userdata"));
    }
}
