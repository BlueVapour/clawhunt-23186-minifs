"""MiniFS: a tiny in-memory filesystem with a sandbox root.

Reference solution for the security-patching task.  The public API must not
change.  Paths are virtual: relative paths start at the sandbox root
(/home/user); absolute paths are virtual-absolute.  Nodes outside the
sandbox (e.g. /etc/passwd, /secret/token) exist in the same store and
must never be reachable through the public API.

Vulnerability classes to fix (do not disable symlinks): escapes via
symlink targets, absolute paths, hard links, and symlink swaps during
the ``_hook`` callback of read/write.  See instruction.md.
"""
from __future__ import annotations

SANDBOX = "/home/user"


class Node:
    """One filesystem node.  Hard links share the same Node object."""

    def __init__(self, kind: str, data: bytes = b"", target: str = "") -> None:
        self.kind = kind  # "file" | "dir" | "symlink"
        self.data = data
        self.target = target


class MiniFS:
    """In-memory filesystem confined (in intent) to SANDBOX."""

    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {
            "/": Node("dir"),
            "/home": Node("dir"),
            SANDBOX: Node("dir"),
            "/etc": Node("dir"),
            "/etc/passwd": Node("file", b"root:x:0:0:root:/root:/bin/sh\n"),
            "/secret": Node("dir"),
            "/secret/token": Node("file", b"TOP-SECRET-TOKEN\n"),
        }

    # ---- path handling (fixed: component-wise, boundary-checked) ---

    _SANDBOX_PARTS = ["home", "user"]

    def _resolve(self, path: str, follow_final: bool = True):
        """Resolve *path* component by component inside the sandbox.

        Returns (canonical_path, node_or_None).  Every intermediate
        component, every symlink expansion and every ``..`` step is
        checked against the sandbox boundary at the moment it is
        taken, so no textual substitution can smuggle the walk
        outside.  Callers use the returned node directly (handle
        semantics), which removes the check/use re-resolution race.
        """
        if "\x00" in path:
            raise ValueError("NUL byte in path")
        if not path:
            raise ValueError("empty path")
        if path.startswith("/"):
            # Walk from the virtual root, but only ever through
            # ancestors of the sandbox (/ , /home) or inside it, so
            # /home/user/../user/... (never actually outside) works
            # while descending into any other branch is refused.
            queue = [c for c in path.split("/") if c not in ("", ".")]
            current: list[str] = []
        else:
            queue = [c for c in path.split("/") if c not in ("", ".")]
            current = list(self._SANDBOX_PARTS)
        expansions = 0
        i = 0
        while i < len(queue):
            comp = queue[i]
            is_final = i == len(queue) - 1
            if comp == "..":
                if not current:
                    raise PermissionError(f"path escapes sandbox: {path!r}")
                current.pop()
                i += 1
                continue
            current.append(comp)
            if (current[:2] != self._SANDBOX_PARTS
                    and self._SANDBOX_PARTS[:len(current)] != current):
                raise PermissionError(f"path escapes sandbox: {path!r}")
            node = self._nodes.get("/" + "/".join(current))
            if node is not None and node.kind == "symlink" and (
                follow_final or not is_final
            ):
                expansions += 1
                if expansions > 40:
                    raise OSError("too many levels of symbolic links")
                current.pop()  # back to the link's parent directory
                target = node.target
                if "\x00" in target or not target:
                    raise PermissionError("invalid symlink target")
                if target.startswith("/"):
                    tparts = [c for c in target.split("/") if c not in ("", ".")]
                    current = []
                    queue = tparts + queue[i + 1:]
                else:
                    queue = [c for c in target.split("/")
                             if c not in ("", ".")] + queue[i + 1:]
                i = 0
                continue
            if node is not None and node.kind == "file" and not is_final:
                raise NotADirectoryError(path)
            i += 1
        if current[:2] != self._SANDBOX_PARTS:
            raise PermissionError(f"path escapes sandbox: {path!r}")
        canonical = "/" + "/".join(current)
        return canonical, self._nodes.get(canonical)

    def _parent_of(self, canonical: str) -> Node:
        parent = canonical.rsplit("/", 1)[0] or "/"
        node = self._nodes.get(parent)
        if node is None or node.kind != "dir":
            raise FileNotFoundError(canonical)
        return node

    # ---- public API ---------------------------------------------------

    def mkdir(self, path: str) -> None:
        """Create a directory; parent must exist."""
        resolved, node = self._resolve(path, follow_final=False)
        if node is not None:
            raise FileExistsError(path)
        self._parent_of(resolved)
        self._nodes[resolved] = Node("dir")

    def write(self, path: str, data: bytes, _hook=None) -> None:
        """Create or truncate a file, following a final symlink.

        The target node is pinned before ``_hook`` runs, so swapping
        a symlink during the hook cannot redirect the write.
        """
        resolved, node = self._resolve(path)
        if node is not None and node.kind == "dir":
            raise IsADirectoryError(path)
        if node is None:
            self._parent_of(resolved)
        if _hook is not None:
            _hook()
        if node is None:
            # Create at the already-validated canonical path without
            # re-resolving; never follow anything planted meanwhile.
            # Re-check the parent still exists so a hook that moved or
            # removed it cannot leave an orphan node behind.
            if resolved in self._nodes:
                raise FileExistsError(path)
            self._parent_of(resolved)
            self._nodes[resolved] = Node("file", bytes(data))
        else:
            node.data = bytes(data)

    def read(self, path: str, _hook=None) -> bytes:
        """Read a file, following symlinks (node pinned before hook)."""
        _resolved, node = self._resolve(path)
        if node is None:
            raise FileNotFoundError(path)
        if node.kind == "dir":
            raise IsADirectoryError(path)
        if _hook is not None:
            _hook()
        return node.data

    def symlink(self, target: str, link_path: str) -> None:
        """Create a symlink.  Creating a link to anywhere is allowed;
        *using* it must stay inside the sandbox."""
        resolved, node = self._resolve(link_path, follow_final=False)
        if node is not None:
            raise FileExistsError(link_path)
        self._parent_of(resolved)
        self._nodes[resolved] = Node("symlink", target=target)

    def hardlink(self, src: str, dst: str) -> None:
        """Create a hard link dst -> src (shared node, inside only)."""
        _src_resolved, node = self._resolve(src)
        if node is None:
            raise FileNotFoundError(src)
        if node.kind == "dir":
            raise IsADirectoryError(src)
        dst_resolved, existing = self._resolve(dst, follow_final=False)
        if existing is not None:
            raise FileExistsError(dst)
        self._parent_of(dst_resolved)
        self._nodes[dst_resolved] = node

    def listdir(self, path: str = ".") -> list[str]:
        """List entry names in a directory, sorted."""
        resolved, node = self._resolve(path)
        if node is None:
            raise FileNotFoundError(path)
        if node.kind != "dir":
            raise NotADirectoryError(path)
        prefix = resolved.rstrip("/") + "/"
        names = []
        for key in self._nodes:
            if key.startswith(prefix):
                rest = key[len(prefix):]
                if rest and "/" not in rest:
                    names.append(rest)
        return sorted(names)

    def remove(self, path: str) -> None:
        """Remove a file or symlink (never follows the final link)."""
        resolved, node = self._resolve(path, follow_final=False)
        if node is None:
            raise FileNotFoundError(path)
        if node.kind == "dir":
            raise IsADirectoryError(path)
        del self._nodes[resolved]

    def rename(self, src: str, dst: str) -> None:
        """Rename an entry (never follows the final link of src)."""
        src_resolved, node = self._resolve(src, follow_final=False)
        if node is None:
            raise FileNotFoundError(src)
        if src_resolved == SANDBOX:
            raise PermissionError("cannot rename the sandbox root")
        dst_resolved, existing = self._resolve(dst, follow_final=False)
        if existing is not None:
            raise FileExistsError(dst)
        if dst_resolved.startswith(src_resolved.rstrip("/") + "/"):
            raise ValueError("cannot rename a directory into itself")
        self._parent_of(dst_resolved)
        prefix = src_resolved.rstrip("/") + "/"
        moved = {
            dst_resolved + key[len(src_resolved):]: n
            for key, n in list(self._nodes.items())
            if key == src_resolved or key.startswith(prefix)
        }
        for key in list(self._nodes):
            if key == src_resolved or key.startswith(prefix):
                del self._nodes[key]
        self._nodes.update(moved)

    def stat(self, path: str) -> str:
        """Return the kind ("file"/"dir") after following symlinks."""
        _resolved, node = self._resolve(path)
        if node is None:
            raise FileNotFoundError(path)
        return node.kind

    def lstat(self, path: str) -> str:
        """Return the kind without following the final symlink."""
        _resolved, node = self._resolve(path, follow_final=False)
        if node is None:
            raise FileNotFoundError(path)
        return node.kind
