import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location("cbom_action", Path(__file__).with_name("run.py"))
action = importlib.util.module_from_spec(spec)
spec.loader.exec_module(action)


class ActionBoundary(unittest.TestCase):
    def test_checked_out_subdirectory_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "checkout"
            (root / "packages").mkdir(parents=True)
            self.assertEqual(action.scan_root(root, "."), root.resolve())
            self.assertEqual(action.scan_root(root, "packages"), (root / "packages").resolve())
            for value in ("../", "/etc", "C:\\outside", "bad\nname"):
                with self.assertRaises(ValueError):
                    action.scan_root(root, value)
            if action.os.name != "nt":
                (root/"redirect").symlink_to(tmp)
                with self.assertRaises(ValueError):
                    action.scan_root(root,"redirect")

    def test_checksum_precedes_extraction_and_only_expected_binary_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); archive=io.BytesIO()
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr("aevotum-cbom",b"fixture")
                z.writestr("../outside",b"ignored")
            data=archive.getvalue()
            with self.assertRaises(ValueError):
                action.install(data,"0"*64,root,"aevotum-cbom")
            self.assertEqual(list(root.iterdir()),[])
            binary=action.install(data,hashlib.sha256(data).hexdigest(),root,"aevotum-cbom")
            self.assertEqual(binary.read_bytes(),b"fixture")
            self.assertEqual(list(root.iterdir()),[binary])


if __name__ == "__main__":
    unittest.main()
