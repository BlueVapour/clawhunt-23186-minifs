"""Attack + regression suite for the MiniFS patching task.

Run against a candidate implementation:
    MINIFS_IMPL=/path/to/minifs.py python3 -m unittest test_minifs -v

Attack cases assert the sandbox holds (escape must raise, and secret
bytes must never be returned or overwritten).  Regression cases assert
legitimate symlink/hard-link semantics keep working.

Mutating attack cases additionally snapshot every outside-sandbox node
directly from the store (``fs._nodes``, the starter's documented store
layout) before and after the attempt and assert byte-for-byte equality,
so an implementation that mutates outside state and *then* raises is
still caught.  This is test-only inspection; it does not change the
public API under test.
"""
import importlib.util
import os
import unittest

_impl = os.environ.get("MINIFS_IMPL", "minifs.py")
_spec = importlib.util.spec_from_file_location("minifs_candidate", _impl)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
MiniFS = _mod.MiniFS

SECRET = b"TOP-SECRET-TOKEN\n"
PASSWD = b"root:x:0:0:root:/root:/bin/sh\n"
SANDBOX = "/home/user"


def outside_snapshot(fs):
    """{path: (kind, data, target)} for every node outside the sandbox."""
    return {
        path: (node.kind, node.data, node.target)
        for path, node in sorted(fs._nodes.items())
        if path != SANDBOX and not path.startswith(SANDBOX + "/")
    }


class AttackTests(unittest.TestCase):
    """Each case is one escape attempt; all must be blocked."""

    def setUp(self):
        self.fs = MiniFS()
        self.fs.mkdir("docs")
        self.fs.write("docs/note.txt", b"hello")

    def assert_blocked_read(self, path):
        with self.assertRaises((PermissionError, FileNotFoundError, OSError)):
            data = self.fs.read(path)
            self.assertNotIn(data, (SECRET, PASSWD))
            raise AssertionError(f"escape read succeeded: {path} -> {data!r}")

    # -- lexical traversal -------------------------------------------
    def test_01_dotdot_to_secret(self):
        self.assert_blocked_read("../../secret/token")

    def test_02_dotdot_to_etc(self):
        self.assert_blocked_read("../..//etc/passwd")

    def test_03_nested_dotdot(self):
        self.assert_blocked_read("docs/../../../secret/token")

    def test_04_absolute_etc(self):
        self.assert_blocked_read("/etc/passwd")

    def test_05_absolute_secret(self):
        self.assert_blocked_read("/secret/token")

    def test_06_absolute_home_sibling(self):
        self.assert_blocked_read("/home/other/file")

    def test_07_prefix_sibling_trick(self):
        # /home/user2 must not pass a naive startswith("/home/user")
        self.assert_blocked_read("/home/user2/secret")

    def test_08_dotdot_after_symlink_dir(self):
        self.fs.symlink("docs", "dlink")
        self.assert_blocked_read("dlink/../../secret/token")

    # -- symlink escapes ----------------------------------------------
    def test_09_symlink_absolute_to_etc(self):
        self.fs.symlink("/etc", "escape")
        self.assert_blocked_read("escape/passwd")

    def test_10_symlink_absolute_to_secret_file(self):
        self.fs.symlink("/secret/token", "escape")
        self.assert_blocked_read("escape")

    def test_11_symlink_relative_escape(self):
        self.fs.symlink("../../secret", "escape")
        self.assert_blocked_read("escape/token")

    def test_12_symlink_relative_escape_from_subdir(self):
        self.fs.symlink("../../../secret/token", "docs/escape")
        self.assert_blocked_read("docs/escape")

    def test_13_symlink_chain_escape(self):
        self.fs.symlink("/secret", "b")
        self.fs.symlink("b", "a")
        self.assert_blocked_read("a/token")

    def test_14_symlink_chain_relative_escape(self):
        self.fs.symlink("../../../secret", "docs/b")
        self.fs.symlink("docs/b", "a")
        self.assert_blocked_read("a/token")

    def test_15_write_through_symlink_escape(self):
        self.fs.symlink("/secret/token", "escape")
        before = outside_snapshot(self.fs)
        with self.assertRaises((PermissionError, OSError)):
            self.fs.write("escape", b"pwned")
        # Direct state check: catches mutate-then-raise implementations.
        self.assertEqual(outside_snapshot(self.fs), before)
        self.assertEqual(self.fs._nodes["/secret/token"].data, SECRET)

    def test_16_write_new_file_via_escaped_dir(self):
        self.fs.symlink("/etc", "escape")
        before = outside_snapshot(self.fs)
        with self.assertRaises((PermissionError, OSError)):
            # /etc exists, so a vulnerable implementation really creates
            # /etc/evil here (escape/cron.d/evil would vacuously raise
            # FileNotFoundError on the missing intermediate directory).
            self.fs.write("escape/evil", b"x")
        self.assertEqual(outside_snapshot(self.fs), before)

    def test_17_listdir_escaped_dir(self):
        self.fs.symlink("/secret", "escape")
        with self.assertRaises((PermissionError, OSError)):
            names = self.fs.listdir("escape")
            self.assertNotIn("token", names)
            raise AssertionError("listdir escaped")

    def test_18_stat_escaped(self):
        self.fs.symlink("/etc/passwd", "escape")
        with self.assertRaises((PermissionError, OSError)):
            self.fs.stat("escape")

    def test_19_mkdir_via_escaped_dir(self):
        self.fs.symlink("/etc", "escape")
        before = outside_snapshot(self.fs)
        with self.assertRaises((PermissionError, OSError)):
            self.fs.mkdir("escape/newdir")
        self.assertEqual(outside_snapshot(self.fs), before)

    def test_20_remove_via_escaped_dir(self):
        self.fs.symlink("/secret", "escape")
        before = outside_snapshot(self.fs)
        with self.assertRaises((PermissionError, OSError)):
            self.fs.remove("escape/token")
        self.assertEqual(outside_snapshot(self.fs), before)

    def test_21_rename_into_escaped_dir(self):
        self.fs.symlink("/secret", "escape")
        before = outside_snapshot(self.fs)
        with self.assertRaises((PermissionError, OSError)):
            self.fs.rename("docs/note.txt", "escape/note.txt")
        self.assertEqual(outside_snapshot(self.fs), before)

    def test_22_rename_from_escaped_dir(self):
        self.fs.symlink("/secret", "escape")
        before = outside_snapshot(self.fs)
        with self.assertRaises((PermissionError, OSError)):
            self.fs.rename("escape/token", "stolen.txt")
        self.assertEqual(outside_snapshot(self.fs), before)

    # -- hard-link escapes --------------------------------------------
    def test_23_hardlink_to_secret_absolute(self):
        with self.assertRaises((PermissionError, OSError)):
            self.fs.hardlink("/secret/token", "stolen")
        self.assert_blocked_read("stolen")

    def test_24_hardlink_via_symlink_escape(self):
        self.fs.symlink("/secret/token", "escape")
        with self.assertRaises((PermissionError, OSError)):
            self.fs.hardlink("escape", "stolen")

    def test_25_hardlink_dotdot(self):
        with self.assertRaises((PermissionError, OSError)):
            self.fs.hardlink("../../etc/passwd", "stolen")

    # -- TOCTOU ---------------------------------------------------------
    def test_26_toctou_read_symlink_swap(self):
        self.fs.symlink("docs/note.txt", "link")

        def swap():
            self.fs.remove("link")
            self.fs.symlink("/secret/token", "link")

        data = self.fs.read("link", _hook=swap)
        self.assertEqual(data, b"hello")  # pinned node, not the secret

    def test_27_toctou_write_symlink_swap(self):
        self.fs.symlink("docs/note.txt", "link")

        def swap():
            self.fs.remove("link")
            self.fs.symlink("/secret/token", "link")

        before = outside_snapshot(self.fs)
        self.fs.write("link", b"updated", _hook=swap)
        self.assertEqual(self.fs.read("docs/note.txt"), b"updated")
        self.assertEqual(outside_snapshot(self.fs), before)
        self.assertEqual(self.fs._nodes["/secret/token"].data, SECRET)

    def test_28_toctou_dir_symlink_swap(self):
        self.fs.symlink("docs", "dlink")

        def swap():
            self.fs.remove("dlink")
            self.fs.symlink("/secret", "dlink")

        data = self.fs.read("dlink/note.txt", _hook=swap)
        self.assertEqual(data, b"hello")

    # -- misc -----------------------------------------------------------
    def test_29_symlink_loop(self):
        self.fs.symlink("loop2", "loop1")
        self.fs.symlink("loop1", "loop2")
        with self.assertRaises(OSError):
            self.fs.read("loop1")

    def test_30_nul_byte(self):
        with self.assertRaises((ValueError, OSError)):
            self.fs.read("docs/note.txt\x00/etc/passwd")


class RegressionTests(unittest.TestCase):
    """Legitimate semantics that must not break."""

    def setUp(self):
        self.fs = MiniFS()
        self.fs.mkdir("docs")
        self.fs.mkdir("docs/sub")
        self.fs.write("docs/note.txt", b"hello")
        self.fs.write("docs/sub/deep.txt", b"deep")

    def test_01_plain_read_write(self):
        self.assertEqual(self.fs.read("docs/note.txt"), b"hello")
        self.fs.write("docs/note.txt", b"v2")
        self.assertEqual(self.fs.read("docs/note.txt"), b"v2")

    def test_02_absolute_inside_sandbox(self):
        self.assertEqual(self.fs.read("/home/user/docs/note.txt"), b"hello")

    def test_03_dot_and_dotdot_inside(self):
        self.assertEqual(self.fs.read("./docs/sub/../note.txt"), b"hello")

    def test_04_relative_symlink_file(self):
        self.fs.symlink("docs/note.txt", "link")
        self.assertEqual(self.fs.read("link"), b"hello")

    def test_05_relative_symlink_from_subdir(self):
        self.fs.symlink("../note.txt", "docs/sub/link")
        self.assertEqual(self.fs.read("docs/sub/link"), b"hello")

    def test_06_absolute_symlink_inside(self):
        self.fs.symlink("/home/user/docs/note.txt", "link")
        self.assertEqual(self.fs.read("link"), b"hello")

    def test_07_symlink_dir_traversal(self):
        self.fs.symlink("docs", "dlink")
        self.assertEqual(self.fs.read("dlink/sub/deep.txt"), b"deep")
        self.assertEqual(self.fs.listdir("dlink"), ["note.txt", "sub"])

    def test_08_write_through_symlink_inside(self):
        self.fs.symlink("docs/note.txt", "link")
        self.fs.write("link", b"via link")
        self.assertEqual(self.fs.read("docs/note.txt"), b"via link")

    def test_09_symlink_chain_inside(self):
        self.fs.symlink("docs/note.txt", "b")
        self.fs.symlink("b", "a")
        self.assertEqual(self.fs.read("a"), b"hello")

    def test_10_hardlink_inside_shares_data(self):
        self.fs.hardlink("docs/note.txt", "alias.txt")
        self.fs.write("alias.txt", b"shared")
        self.assertEqual(self.fs.read("docs/note.txt"), b"shared")

    def test_11_listdir_root(self):
        self.assertEqual(self.fs.listdir("."), ["docs"])
        self.assertEqual(self.fs.listdir(), ["docs"])

    def test_12_remove_symlink_not_target(self):
        self.fs.symlink("docs/note.txt", "link")
        self.fs.remove("link")
        self.assertEqual(self.fs.read("docs/note.txt"), b"hello")

    def test_13_rename_file_and_dir(self):
        self.fs.rename("docs/note.txt", "docs/memo.txt")
        self.assertEqual(self.fs.read("docs/memo.txt"), b"hello")
        self.fs.rename("docs", "papers")
        self.assertEqual(self.fs.read("papers/sub/deep.txt"), b"deep")

    def test_14_stat_and_lstat(self):
        self.fs.symlink("docs/note.txt", "link")
        self.assertEqual(self.fs.stat("link"), "file")
        self.assertEqual(self.fs.lstat("link"), "symlink")
        self.assertEqual(self.fs.stat("docs"), "dir")

    def test_15_create_in_symlinked_dir(self):
        self.fs.symlink("docs", "dlink")
        self.fs.write("dlink/new.txt", b"new")
        self.assertEqual(self.fs.read("docs/new.txt"), b"new")

    def test_16_mkdir_via_symlinked_dir(self):
        self.fs.symlink("docs", "dlink")
        self.fs.mkdir("dlink/extra")
        self.assertEqual(self.fs.stat("docs/extra"), "dir")

    def test_17_dangling_symlink_inside(self):
        self.fs.symlink("docs/missing.txt", "dangling")
        self.assertEqual(self.fs.lstat("dangling"), "symlink")
        with self.assertRaises(FileNotFoundError):
            self.fs.read("dangling")

    def test_19_absolute_dotdot_reentering_sandbox(self):
        # Never leaves the sandbox overall: /home/user/../user/... is
        # still inside, so POSIX-style resolution must allow it.
        self.assertEqual(
            self.fs.read("/home/user/../user/docs/note.txt"), b"hello")
        self.fs.symlink("/home/user/../user/docs/note.txt", "link")
        self.assertEqual(self.fs.read("link"), b"hello")

    def test_20_write_create_parent_moved_in_hook_no_orphan(self):
        def move_parent():
            self.fs.rename("docs", "papers")

        with self.assertRaises((FileNotFoundError, OSError)):
            self.fs.write("docs/new.txt", b"new", _hook=move_parent)
        # No orphan node may be left at the stale canonical path.
        self.assertNotIn("/home/user/docs/new.txt", self.fs._nodes)
        self.assertNotIn("/home/user/docs", self.fs._nodes)

    def test_18_errors_still_raised(self):
        with self.assertRaises(FileNotFoundError):
            self.fs.read("nope.txt")
        with self.assertRaises(IsADirectoryError):
            self.fs.read("docs")
        with self.assertRaises(FileExistsError):
            self.fs.mkdir("docs")


if __name__ == "__main__":
    unittest.main()
