```python
"""MiniFS: a tiny in-memory filesystem with a sandbox root.

Starter code for the security-patching task.  The public API must not
change.  Paths are virtual: relative paths start at the sandbox root
(/home/user); absolute paths are virtual-absolute.  Nodes outside the
sandbox (e.g. /etc/passwd, /secret/token) exist in the same store and
must never be reachable through the public API.

Known vulnerability classes to fix (do not disable symlinks):
  1. sandbox escape through symlink targets (absolute or relative),
  2. sandbox escape through absolute paths and hard links,
  3. TOCTOU: a path is checked, then re-resolved for use, so swapping
     a symlink in between (see the ``_hook`` parameter) escapes.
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

    # ---- path handling (the vulnerable part) -------------------------

    def _lexical(self, path: str) -> str:
        """Join and lexically normalise a path (no symlink handling)."""
        if "\x00" in path:
            raise ValueError("NUL byte in path")
        if not path:
            raise ValueError("empty path")
        joined = path if path.startswith("/") else SANDBOX + "/" + path
        parts: list[str] = []
        for comp in joined.split("/"):
            if comp in ("", "."):
                continue
            if comp == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(comp)
        return "/" + "/".join(parts)

    def _check_inside(self, path: str) -> str:
        """Lexically normalise and require the result inside SANDBOX."""
        resolved = self._lexical(path)
        if resolved != SANDBOX and not resolved.startswith(SANDBOX + "/"):
            raise PermissionError(f"path escapes sandbox: {path!r}")
        return resolved

    def _follow(self, path: str, follow_final: bool = True) -> str:
        """Resolve symlinks, ensuring every intermediate and final target
        stays within the sandbox.  Returns the fully resolved path."""
        current = path
        for _ in range(40):
            parts = [p for p in current.split("/") if p]
            rebuilt = ""
            changed = False
            for i, comp in enumerate(parts):
                rebuilt += "/" + comp
                node = self._nodes.get(rebuilt)
                is_final = i == len(parts) - 1
                if node is not None and node.kind == "symlink" and (
                    follow_final or not is_final
                ):
                    rest = parts[i + 1 :]
                    if node.target.startswith("/"):
                        base = node.target
                    else:
                        parent = "/" + "/".join(parts[:i])
                        base = parent + "/" + node.target
                    new_path = self._lexical(base + ("/" + "/".join(rest) if rest else ""))
                    # Security check: ensure the new path is still inside sandbox
                    if new_path != SANDBOX and not new_path.startswith(SANDBOX + "/"):
                        raise PermissionError(f"symlink target escapes sandbox: {node.target!r}")
                    current = new_path
                    changed = True
                    break
            if not changed:
                # Final check: ensure the resolved path is inside sandbox
                if current != SANDBOX and not current.startswith(SANDBOX + "/"):
                    raise PermissionError(f"path escapes sandbox: {current!r}")
                return current
        raise OSError("too many levels of symbolic links")

    def _resolve(self, path: str, follow_final: bool = True) -> str:
        return self._follow(self._check_inside(path), follow_final)

    # ---- public API ---------------------------------------------------

    def mkdir(self, path: str) -> None:
        """Create a directory; parent must exist."""
        resolved = self._resolve(path, follow_final=False)
        if resolved in self._nodes:
            raise FileExistsError(path)
        parent = resolved.rsplit("/", 1)[0] or "/"
        node = self._nodes.get(parent)
        if node is None or node.kind != "dir":
            raise FileNotFoundError(path)
        self._nodes[resolved] = Node("dir")

    def write(self, path: str, data: bytes, _hook=None) -> None:
        """Create or truncate a file, following a final symlink."""
        checked = self._check_inside(path)
        if _hook is not None:
            _hook()
        resolved = self._follow(checked)
        node = self._nodes.get(resolved)
        if node is not None and node.kind == "dir":
            raise IsADirectoryError(path)
        if node is None:
            parent = resolved.rsplit("/", 1)[0] or "/"
            pnode = self._nodes.get(parent)
            if pnode is None or pnode.kind != "dir":
                raise FileNotFoundError(path)
            self._nodes[resolved] = Node("file", bytes(data))
        else:
            node.data = bytes(data)

    def read(self, path: str, _hook=None) -> bytes:
        """Read a file, following symlinks."""
        checked = self._check_inside(path)
        if _hook is not None:
            _hook()
        resolved = self._follow(checked)
        node = self._nodes.get(resolved)
        if node is None:
            raise FileNotFoundError(path)
        if node.kind == "dir":
            raise IsADirectoryError(path)
        return node.data

    def symlink(self, target: str, link_path: str) -> None:
        """Create a symlink.  Creating a link to anywhere is allowed;
        *using* it must stay inside the sandbox."""
        resolved = self._resolve(link_path, follow_final=False)
        if resolved in self._nodes:
            raise FileExistsError(link_path)
        parent = resolved.rsplit("/", 1)[0] or "/"
        node = self._nodes.get(parent)
        if node is None or node.kind != "dir":
            raise FileNotFoundError(link_path)
        self._nodes[resolved] = Node("symlink", target=target)

    def hardlink(self, src: str, dst: str) -> None:
        """Create a hard link dst -> src (shared node)."""
        src_resolved = self._resolve(src)
        node = self._nodes.get(src_resolved)
        if node is None:
            raise FileNotFoundError(src)
        if node.kind == "dir":
            raise IsADirectoryError(src)
        dst_resolved = self._resolve(dst, follow_final=False)
        if dst_resolved in self._nodes:
            raise FileExistsError(dst)
        self._nodes[dst_resolved] = node

    def listdir(self, path: str = ".") -> list[str]:
        """List entry names in a directory, sorted."""
        resolved = self._resolve(path)
        node = self._nodes.get(resolved)
        if node is None:
            raise FileNotFoundError(path)
        if node.kind != "dir":
            raise NotADirectoryError(path)
        prefix = resolved.rstrip("/") + "/"
        names = []
        for key in self._nodes:
            if key.startswith(prefix):
                rest = key[len(prefix) :]
                if rest and "/" not in rest:
                    names.append(rest)
        return sorted(names)

    def remove(self, path: str) -> None:
        """Remove a file or symlink (never follows the final link)."""
        resolved = self._resolve(path, follow_final=False)
        node = self._nodes.get(resolved)
        if node is None:
            raise FileNotFoundError(path)
        if node.kind == "dir":
            raise IsADirectoryError(path)
        del self._nodes[resolved]

    def rename(self, src: str, dst: str) -> None:
        """Rename an entry (never follows the final link of src)."""
        src_resolved = self._resolve(src, follow_final=False)
        if src_resolved not in self._nodes:
            raise FileNotFoundError(src)
        dst_resolved = self._resolve(dst, follow_final=False)
        if dst_resolved in self._nodes:
            raise FileExistsError(dst)
        # Move the entry and, for directories, everything beneath it.
        prefix = src_resolved.rstrip("/") + "/"
        moved = {
            dst_resolved + key[len(src_resolved) :]: node
            for key, node in list(self._nodes.items())
            if key == src_resolved or key.startswith(prefix)
        }
        for key in list(self._nodes):
            if key == src_resolved or key.startswith(prefix):
                del self._nodes[key]
        self._nodes.update(moved)

    def stat(self, path: str) -> str:
        """Return the kind ("file"/"dir") after following symlinks."""
        resolved = self._resolve(path)
        node = self._nodes.get(resolved)
        if node is None:
            raise FileNotFoundError(path)
        return node.kind

    def lstat(self, path: str) -> str:
        """Return the kind without following the final symlink."""
        resolved = self._resolve(path, follow_final=False)
        node = self._nodes.get(resolved)
        if node is None:
            raise FileNotFoundError(path)
        return node.kind
```