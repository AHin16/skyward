use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use skyward_lp::erhai::{layout, mappings, SYSTEM_PARTITIONS};
use skyward_lp::{initialize_image, read, SECTOR_SIZE};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

struct Input<'a> {
    name: &'a str,
    size: u64,
    sha256: &'a str,
}

fn input(audit: &Value) -> Result<Vec<Input<'_>>> {
    let identity = &audit["metadata"];
    ensure!(
        identity["pre-device"] == "OP615EL1"
            && identity["version_name"] == "OPD2413_16.0.3.501(CN01)",
        "expected the audit of OP615EL1 ColorOS 16.0.3.501"
    );
    SYSTEM_PARTITIONS.into_iter().map(|name| {
        let entry = &audit["partitions"][name];
        let size = entry["size"].as_u64().with_context(|| format!("missing size for {name}"))?;
        let sha256 = entry["sha256"].as_str().with_context(|| format!("missing hash for {name}"))?;
        ensure!(sha256.len() == 64 && sha256.bytes().all(|byte| byte.is_ascii_hexdigit()), "invalid hash for {name}");
        Ok(Input { name, size, sha256 })
    }).collect()
}

fn copy_checked(mut source: impl Read, mut dest: impl Write, input: &Input<'_>) -> Result<()> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    let mut left = input.size;
    while left > 0 {
        let size = left.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..size];
        source.read_exact(chunk).with_context(|| format!("read {}", input.name))?;
        hash.update(&*chunk);
        dest.write_all(chunk).with_context(|| format!("write {}", input.name))?;
        left -= size as u64;
    }
    ensure!(format!("{:x}", hash.finalize()).eq_ignore_ascii_case(input.sha256), "SHA-256 mismatch for {}", input.name);
    Ok(())
}

fn verify(path: &Path, inputs: &[Input<'_>]) -> Result<()> {
    let metadata = read(path, 0)?;
    ensure!(metadata.damaged.is_empty(), "image metadata is damaged");
    let mut image = File::open(path)?;
    let capacity = image.metadata()?.len();
    ensure!(metadata.block_devices.first().is_some_and(|device| device.size == capacity), "image size differs from metadata");
    for (mapping, input) in mappings(&metadata, capacity)?.iter().zip(inputs) {
        ensure!(mapping.name == input.name && mapping.sectors * SECTOR_SIZE == input.size, "extent size differs for {}", input.name);
        image.seek(SeekFrom::Start(mapping.sector * SECTOR_SIZE))?;
        copy_checked(&mut image, std::io::sink(), input)?;
        println!("SHA-256 verified for {}", input.name);
    }
    Ok(())
}

#[cfg(windows)]
fn publish(partial: &Path, output: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileW(from: *const u16, to: *const u16) -> i32;
    }

    let wide = |path: &Path| path.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (from, to) = (wide(partial), wide(output));
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn publish(partial: &Path, output: &Path) -> std::io::Result<()> {
    fs::hard_link(partial, output)?;
    fs::remove_file(partial)
}

fn build(directory: &Path, output: &Path, inputs: &[Input<'_>], userdata: u64, metadata: u64) -> Result<()> {
    ensure!(!output.exists(), "{} already exists", output.display());
    let sizes: [u64; SYSTEM_PARTITIONS.len()] = std::array::from_fn(|index| inputs[index].size);
    let layout = layout(sizes, userdata, metadata)?;
    let capacity = layout.block_devices[0].size;
    let mut name = output.as_os_str().to_os_string();
    name.push(".partial");
    let partial = Path::new(&name);
    let mut image = OpenOptions::new().create_new(true).read(true).write(true).open(partial)?;
    let written = (|| -> Result<()> {
        initialize_image(&mut image, &layout)?;
        for (mapping, input) in mappings(&layout, capacity)?.iter().zip(inputs) {
            let source = File::open(directory.join(format!("{}.img", input.name)))?;
            ensure!(source.metadata()?.len() == input.size, "file length differs for {}", input.name);
            image.seek(SeekFrom::Start(mapping.sector * SECTOR_SIZE))?;
            copy_checked(source, &mut image, input)?;
        }
        image.sync_all().context("flush image")
    })();
    drop(image);
    if let Err(error) = written.and_then(|()| verify(partial, inputs)) {
        return match fs::remove_file(partial) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(format!("remove partial image: {cleanup}"))),
        };
    }
    publish(partial, output).with_context(|| format!("publish verified image {} as {}", partial.display(), output.display()))
}

fn bytes(value: &str, unit: u64) -> Result<u64> {
    value.parse::<u64>()?.checked_mul(unit).context("volume size overflow")
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, audit, images, output, userdata, metadata] if command == "build" => {
            let audit = serde_json::from_reader(File::open(audit)?)?;
            build(Path::new(images), Path::new(output), &input(&audit)?, bytes(userdata, 1 << 30)?, bytes(metadata, 1 << 20)?)
        }
        [command, audit, output] if command == "verify" => {
            let audit = serde_json::from_reader(File::open(audit)?)?;
            verify(Path::new(output), &input(&audit)?)
        }
        _ => bail!("usage: build <ota-audit.json> <images> <output> <userdata-GiB> <metadata-MiB> | verify <ota-audit.json> <image>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_partition_payload_with_unexpected_hash() {
        let input = Input { name: "system", size: 4096, sha256: &"0".repeat(64) };
        let result = copy_checked(&[1; 4096][..], std::io::sink(), &input);
        assert!(result.unwrap_err().to_string().contains("SHA-256 mismatch for system"));
    }
}
