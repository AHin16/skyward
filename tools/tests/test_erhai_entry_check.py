import runpy
import unittest
from pathlib import Path


BUILDER = runpy.run_path(str(Path(__file__).resolve().parents[1] / "build-erhai-mount-check.py"))


class EntryCheckTests(unittest.TestCase):
    def test_uses_a_distinct_skyward_package_identity(self):
        manifest = BUILDER["tomllib"].loads(BUILDER["ENTRY_MANIFEST"].decode())
        self.assertEqual(manifest["id"], "coloros-erhai-entry-check")
        self.assertEqual(manifest["filesystem"], "raw")
        self.assertEqual(manifest["init"], "/init")
        self.assertLessEqual(len(manifest["name"]), 32)

    def test_ramdisk_contains_early_console_and_only_the_entry_program(self):
        program = bytes(range(1, 47))
        archive = BUILDER["entry_cpio"](program)
        files = {}
        position = 0
        while position < len(archive):
            header = archive[position:position + 110]
            self.assertEqual(header[:6], b"070701")
            fields = [int(header[6 + index * 8:14 + index * 8], 16) for index in range(13)]
            name_start = position + 110
            name = archive[name_start:name_start + fields[11] - 1].decode()
            data_start = (name_start + fields[11] + 3) & ~3
            data = archive[data_start:data_start + fields[6]]
            files[name] = (fields[1], fields[9], fields[10], data)
            position = (data_start + fields[6] + 3) & ~3
        self.assertEqual(list(files), ["dev", "dev/console", "dev/kmsg", "init", "TRAILER!!!"])
        self.assertEqual(files["dev/console"], (0o20600, 5, 1, b""))
        self.assertEqual(files["dev/kmsg"], (0o20600, 1, 11, b""))
        self.assertEqual(files["init"], (0o100750, 0, 0, program))


if __name__ == "__main__":
    unittest.main()
