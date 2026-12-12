import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile


MANIFEST = b'''id = "coloros-erhai-mount-check"
name = "ColorOS Mount Check"
version = "16.0.3.501 probe2"
filesystem = "raw"
init = "/init"
'''
ENTRY_MANIFEST = b'''id = "coloros-erhai-entry-check"
name = "ColorOS Entry Check"
version = "16.0.3.501 entry1"
filesystem = "raw"
init = "/init"
'''
ERHAI_BOOT_SIZE = 100663296
ERHAI_INIT_BOOT_SIZE = 8388608
BLOCK = 4096
SECTOR = 512
METADATA_SIZE = 128 << 20
METADATA_FS_MAGIC = b"\x10\x20\xf5\xf2"
ENTRIES = ("system.toml", "boot.img", "init_boot.img", "rootfs.img")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def at(source, offset, length):
    source.seek(offset)
    content = source.read(length)
    require(len(content) == length, "truncated private image")
    return content


def metadata_range(image):
    with image.open("rb") as source:
        geometry = at(source, BLOCK, BLOCK)
        require(geometry == at(source, 2 * BLOCK, BLOCK), "geometry copies differ")
        magic, size, digest, max_size, slots, block = struct.unpack_from("<II32sIII", geometry)
        require((magic, size, max_size, slots, block) == (0x616c4467, 52, BLOCK, 1, BLOCK), "unexpected private image geometry")
        require(hashlib.sha256(geometry[:8] + bytes(32) + geometry[40:52]).digest() == digest, "invalid geometry checksum")
        header = at(source, 3 * BLOCK, BLOCK)
        require(header == at(source, 4 * BLOCK, BLOCK), "partition table copies differ")
        magic, major, minor, size, digest, length, table_digest = struct.unpack_from("<IHHI32sI32s", header)
        require((magic, major, minor, size) == (0x414c5030, 10, 0, 128), "unexpected partition table header")
        require(0 < length <= BLOCK - size, "truncated partition tables")
        tables = header[size:size + length]
        require(hashlib.sha256(header[:12] + bytes(32) + header[44:size]).digest() == digest, "invalid header checksum")
        require(hashlib.sha256(tables).digest() == table_digest, "invalid table checksum")
        partition_offset, partition_count, partition_size = struct.unpack_from("<III", header, 80)
        extent_offset, extent_count, extent_size = struct.unpack_from("<III", header, 92)
        require((partition_count, partition_size, extent_count, extent_size) == (20, 52, 20, 24), "unexpected private partition count")
        volume = None
        end = 2048
        for index in range(partition_count):
            entry = partition_offset + index * partition_size
            name, attributes, extent, count, group = struct.unpack_from("<36sIIII", tables, entry)
            name = name.split(b"\0", 1)[0]
            require((extent, count, group) == (index, 1, 0), "unexpected private partition extents")
            entry = extent_offset + extent * extent_size
            sectors, kind, start, device = struct.unpack_from("<QIQI", tables, entry)
            require(kind == device == 0 and start >= end and sectors > 0, "out-of-order or overlapping partition extents")
            end = start + sectors
            if name == b"metadata":
                require(volume is None and attributes == 0 and sectors * SECTOR == METADATA_SIZE, "unexpected private metadata size")
                volume = (start * SECTOR, sectors * SECTOR)
        require(volume is not None and end * SECTOR == image.stat().st_size, "invalid private image bounds")
        return volume


def cpio_entry(name, data, mode, index, rdev=(0, 0)):
    name = name.encode("ascii") + b"\0"
    fields = (index, mode, 0, 0, 1, 0, len(data), 0, 0, *rdev, len(name), 0)
    header = b"070701" + "".join(f"{value:08x}" for value in fields).encode("ascii")
    entry = header + name
    entry += bytes(-len(entry) % 4)
    return entry + data + bytes(-len(data) % 4)


def entry_cpio(program):
    return b"".join((
        cpio_entry("dev", b"", stat.S_IFDIR | 0o755, 1),
        cpio_entry("dev/console", b"", stat.S_IFCHR | 0o600, 2, (5, 1)),
        cpio_entry("dev/kmsg", b"", stat.S_IFCHR | 0o600, 3, (1, 11)),
        cpio_entry("init", program, stat.S_IFREG | 0o750, 4),
        cpio_entry("TRAILER!!!", b"", 0, 5),
    ))


def init_boot_image(template, program, lz4, *, entry=False):
    with template.open("rb") as source:
        header = bytearray(source.read(BLOCK))
    require(len(header) == BLOCK, "truncated init_boot header")
    require(header[:8] == b"ANDROID!" and struct.unpack_from("<I", header, 40)[0] == 4, "expected boot v4")
    require(struct.unpack_from("<I", header, 8)[0] == 0, "init_boot template unexpectedly contains a kernel")
    contents = program.read_bytes()
    require(contents.startswith(b"\x7fELF\x02\x01") and struct.unpack_from("<H", contents, 18)[0] == 183, "expected an AArch64 ELF")
    if entry:
        require(b"skyward erhai entry check: reached /init" in contents, "binary lacks the Erhai entry marker")
        cpio = entry_cpio(contents)
    else:
        require(b"ColorOS first-stage mount check passed." in contents, "binary lacks the ColorOS mount check")
        cpio = cpio_entry("init", contents, stat.S_IFREG | 0o750, 1) + cpio_entry("TRAILER!!!", b"", 0, 2)
    ramdisk = subprocess.run([lz4, "-l", "-c"], input=cpio, check=True, capture_output=True).stdout
    require(ramdisk[:4] == b"\x02\x21\x4c\x18", "expected an LZ4 legacy ramdisk")
    checked = subprocess.run([lz4, "-d", "-c"], input=ramdisk, check=True, capture_output=True).stdout
    require(checked == cpio, "init_boot ramdisk verification failed")
    struct.pack_into("<I", header, 12, len(ramdisk))
    struct.pack_into("<I", header, 1580, 0)
    image = bytes(header) + ramdisk + bytes(-len(ramdisk) % BLOCK)
    require(len(image) < template.stat().st_size, "probe init_boot does not fit its partition")
    return image


def stream(source, target, count, digest):
    while count:
        data = source.read(min(count, 8 << 20))
        require(data, "truncated input image")
        target.write(data)
        digest.update(data)
        count -= len(data)


def write_root(archive, image, formatted, volume, content_size, store_root):
    offset, size = volume
    root_hash = hashlib.sha256()
    info = zipfile.ZipInfo("rootfs.img")
    info.compress_type = zipfile.ZIP_STORED if store_root else zipfile.ZIP_DEFLATED
    info.compress_level = 1
    with image.open("rb") as blank, formatted.open("rb") as filesystem, archive.open(info, "w", force_zip64=True) as target:
        stream(blank, target, offset, root_hash)
        stream(filesystem, target, size, root_hash)
        blank.seek(size, 1)
        stream(blank, target, content_size - offset - size, root_hash)
    return root_hash.hexdigest()


def verify(path, boot_hash, init_boot, root_hash, root_size, offset):
    with zipfile.ZipFile(path) as archive:
        require(tuple(archive.namelist()) == ENTRIES, "unexpected package files")
        require(tomllib.loads(archive.read("system.toml").decode()) == tomllib.loads(MANIFEST.decode()), "invalid Skyward probe manifest")
        require(archive.read("init_boot.img") == init_boot, "init_boot differs in ZIP")
        with archive.open("boot.img") as boot:
            require(hashlib.file_digest(boot, "sha256").hexdigest() == boot_hash, "boot differs in ZIP")
        require(archive.getinfo("rootfs.img").file_size == root_size, "root image size differs in ZIP")
        with archive.open("rootfs.img") as root:
            root.seek(offset + 1024)
            require(root.read(4) == METADATA_FS_MAGIC, "private metadata is unformatted in ZIP")
            root.seek(0)
            require(hashlib.file_digest(root, "sha256").hexdigest() == root_hash, "root image differs in ZIP")


def build(args):
    require(args.lz4 is not None, "provide --lz4 or add lz4 to PATH")
    audit = json.loads(args.audit.read_text(encoding="utf-8"))
    require(audit["metadata"]["pre-device"] == "OP615EL1"
            and audit["metadata"]["version_name"] == "OPD2413_16.0.3.501(CN01)", "unexpected OTA source")
    size = args.private_image.stat().st_size
    volume = metadata_range(args.private_image)
    boot = args.images / "boot.img"
    template = args.images / "init_boot.img"
    for path in (boot, template):
        require(sha256(path) == audit["partitions"][path.stem]["sha256"], f"{path.name} differs from OTA")
    init_boot = init_boot_image(template, args.system_init, args.lz4)
    require(not args.output.exists(), "output already exists")
    partial = args.output.with_name(args.output.name + ".partial")
    with tempfile.TemporaryDirectory(prefix="erhai-probe-", dir=args.output.parent) as working:
        formatted = Path(working) / "metadata.img"
        with formatted.open("xb") as volume_file:
            volume_file.truncate(volume[1])
        subprocess.run([args.make_f2fs, "-f", "-t", "0", "-l", "skyward_metadata", str(formatted)], check=True)
        with formatted.open("rb") as volume_file:
            require(at(volume_file, 1024, 4) == METADATA_FS_MAGIC, "invalid F2FS signature")
        print("Writing ZIP64 mount-check package", flush=True)
        with zipfile.ZipFile(partial, "x", allowZip64=True) as archive:
            archive.writestr("system.toml", MANIFEST)
            archive.write(boot, "boot.img")
            archive.writestr("init_boot.img", init_boot)
            root_hash = write_root(archive, args.private_image, formatted, volume, size, args.store_root)
        print("Verifying ZIP CRCs, boot images and full root image", flush=True)
        verify(partial, audit["partitions"]["boot"]["sha256"], init_boot, root_hash, size, volume[0])
        if os.name == "nt":
            partial.rename(args.output)
        else:
            os.link(partial, args.output)
            partial.unlink()
    print(f"Verified rootfs SHA-256 {root_hash}", flush=True)


def build_entry(args):
    require(args.lz4 is not None, "provide --lz4 or add lz4 to PATH")
    require(args.boot.stat().st_size == ERHAI_BOOT_SIZE, "unexpected main boot partition size")
    require(args.init_boot.stat().st_size == ERHAI_INIT_BOOT_SIZE, "unexpected main init_boot partition size")
    require(sha256(args.boot) == args.boot_sha256.lower(), "main boot SHA-256 mismatch")
    require(sha256(args.init_boot) == args.init_boot_sha256.lower(), "main init_boot SHA-256 mismatch")
    with args.boot.open("rb") as source:
        boot_header = source.read(BLOCK)
    require(boot_header[:8] == b"ANDROID!" and struct.unpack_from("<I", boot_header, 40)[0] == 4
            and struct.unpack_from("<I", boot_header, 8)[0] > 0, "expected the main v4 boot image")
    init_boot = init_boot_image(args.init_boot, args.program, args.lz4, entry=True)
    root = bytes(BLOCK)
    require(not args.output.exists(), "output already exists")
    partial = args.output.with_name(args.output.name + ".partial")
    with zipfile.ZipFile(partial, "x") as archive:
        archive.writestr("system.toml", ENTRY_MANIFEST)
        archive.write(args.boot, "boot.img", compress_type=zipfile.ZIP_DEFLATED, compresslevel=1)
        archive.writestr("init_boot.img", init_boot)
        archive.writestr("rootfs.img", root)
    with zipfile.ZipFile(partial) as archive:
        require(tuple(archive.namelist()) == ENTRIES, "unexpected entry-check package files")
        require(archive.read("system.toml") == ENTRY_MANIFEST, "entry-check manifest differs in ZIP")
        require(archive.read("init_boot.img") == init_boot, "init_boot differs in ZIP")
        require(archive.read("rootfs.img") == root, "entry-check placeholder differs in ZIP")
        with archive.open("boot.img") as boot:
            require(hashlib.file_digest(boot, "sha256").hexdigest() == args.boot_sha256.lower(), "main boot differs in ZIP")
    if os.name == "nt":
        partial.rename(args.output)
    else:
        os.link(partial, args.output)
        partial.unlink()


def main():
    parser = argparse.ArgumentParser(description="Build an Erhai read-only mount-check package")
    for option in ("audit", "images", "private-image", "system-init", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--lz4", default=shutil.which("lz4"))
    parser.add_argument("--make-f2fs", required=True)
    parser.add_argument("--store-root", action="store_true", help="store the private image without compression")
    build(parser.parse_args())


def entry_main():
    parser = argparse.ArgumentParser(description="Build an Erhai first-stage entry-check package")
    for option in ("boot", "init-boot", "program", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--boot-sha256", required=True)
    parser.add_argument("--init-boot-sha256", required=True)
    parser.add_argument("--lz4", default=shutil.which("lz4"))
    build_entry(parser.parse_args(sys.argv[2:]))


if __name__ == "__main__":
    if sys.argv[1:2] == ["entry-check"]:
        entry_main()
    else:
        main()
