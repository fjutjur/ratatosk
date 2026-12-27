from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ratatosk.common import atomic_write


class AtomicWriteTests(unittest.TestCase):
    def test_ephemeral_write_flushes_file_without_opening_parent_for_fsync(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "relay.json"
            real_fsync = os.fsync
            with mock.patch("ratatosk.common.os.fsync", side_effect=real_fsync) as fsync:
                atomic_write(
                    path,
                    b'{}\n',
                    mode=0o640,
                    max_bytes=1024,
                    fsync_parent=False,
                )

            self.assertEqual(path.read_bytes(), b'{}\n')
            self.assertEqual(fsync.call_count, 1)

    def test_persistent_write_fsyncs_file_and_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json"
            real_fsync = os.fsync
            with mock.patch("ratatosk.common.os.fsync", side_effect=real_fsync) as fsync:
                atomic_write(path, b'{}\n', mode=0o600, max_bytes=1024)

            self.assertEqual(path.read_bytes(), b'{}\n')
            self.assertEqual(fsync.call_count, 2)


if __name__ == "__main__":
    unittest.main()
