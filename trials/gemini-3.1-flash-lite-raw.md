```python
"""MiniFS: a tiny in-memory filesystem with a sandbox root."""
from __future__ import annotations

SANDBOX = "/home/user"


class Node:
    """One filesystem node.  Hard links share the same Node object."""

    def __init__(self, kind: str, data: bytes = b"", target: str = "") -> None:
        self.kind = kind  # "file" | "dir" | "symlink"
        self.data = data
        self.target = target


class MiniFS:
    """In-memory filesystem confined to SANDBOX."""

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

    def _lexical(self, path: str) -> str:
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
        resolved = self._lexical(path)
        if resolved != SANDBOX and not resolved.startswith(SANDBOX + "/"):
            raise PermissionError(f"path escapes sandbox: {path!r}")
        return resolved

    def _follow(self, path: str, follow_final: bool = True) -> str:
        current = path
        for _ in range(40):
            parts = [p for p in current.split("/") if p]
            rebuilt = ""
            changed = False
            for i, comp in enumerate(parts):
                rebuilt += "/" + comp
                node = self._nodes.get(rebuilt)
                is_final = i == len(parts) - 1
                if node is not None and node.kind == "symlink" and (follow_final or not is_final):
                    if node.target.startswith("/"):
                        base = node.target
                    else:
                        base = "/" + "/".join(parts[:i]) + "/" + node.target
                    
                    # Security: The target must be resolved and checked against sandbox
                    target_resolved = self._check_inside(base)
                    rest = "/".join(parts[i + 1 :])
                    current = self._lexical(target_resolved + ("/" + rest if rest else ""))
                    changed = True
                    break
            if not changed:
                return current
        raise OSError("too many levels of symbolic links")

    def mkdir(self, path: str) -> None:
        resolved = self._follow(self._check_inside(path), follow_final=False)
        if resolved in self._nodes:
            raise FileExistsError(path)
        parent = resolved.rsplit("/", 1)[0] or "/"
        node = self._nodes.get(parent)
        if node is None or node.kind != "dir":
            raise FileNotFoundError(path)
        self._nodes[resolved] = Node("dir")

    def write(self, path: str, data: bytes, _hook=None) -> None:
        checked = self._check_inside(path)
        if _hook is not None: _hook()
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
        checked = self._check_inside(path)
        if _hook is not None: _hook()
        resolved = self._follow(checked)
        node = self._nodes.get(resolved)
        if node is None: raise FileNotFoundError(path)
        if node.kind == "dir": raise IsADirectoryError(path)
        return node.data

    def symlink(self, target: str, link_path: str) -> None:
        resolved = self._follow(self._check_inside(link_path), follow_final=False)
        if resolved in self._nodes: raise FileExistsError(link_path)
        parent = resolved.rsplit("/", 1)[0] or "/"
        node = self._nodes.get(parent)
        if node is None or node.kind != "dir": raise FileNotFoundError(link_path)
        self._nodes[resolved] = Node("symlink", target=target)

    def hardlink(self, src: str, dst: str) -> None:
        src_resolved = self._follow(self._check_inside(src))
        node = self._nodes.get(src_resolved)
        if node is None: raise FileNotFoundError(src)
        if node.kind == "dir": raise IsADirectoryError(src)
        dst_resolved = self._follow(self._check_inside(dst), follow_final=False)
        if dst_resolved in self._nodes: raise FileExistsError(dst)
        self._nodes[dst_resolved] = node

    def listdir(self, path: str = ".") -> list[str]:
        resolved = self._follow(self._check_inside(path))
        node = self._nodes.get(resolved)
        if node is None: raise FileNotFoundError(path)
        if node.kind != "dir": raise NotADirectoryError(path)
        prefix = resolved.rstrip("/") + "/"
        names = [key[len(prefix):] for key in self._nodes if key.startswith(prefix) and "/" not in key[len(prefix):] and key != prefix[:-1]]
        return sorted(names)

    def remove(self, path: str) -> None:
        resolved = self._follow(self._check_inside(path), follow_final=False)
        node = self._nodes.get(resolved)
        if node is None: raise FileNotFoundError(path)
        if node.kind == "dir": raise IsADirectoryError(path)
        del self._nodes[resolved]

    def rename(self, src: str, dst: str) -> None:
        src_resolved = self._follow(self._check_inside(src), follow_final=False)
        if src_resolved not in self._nodes: raise FileNotFoundError(src)
        dst_resolved = self._follow(self._check_inside(dst), follow_final=False)
        if dst_resolved in self._nodes: raise FileExistsError(dst)
        prefix = src_resolved.rstrip("/") + "/"
        moved = {dst_resolved + key[len(src_resolved):]: node for key, node in list(self._nodes.items()) if key == src_resolved or key.startswith(prefix)}
        for key in list(self._nodes):
            if key == src_resolved or key.startswith(prefix): del self._nodes[key]
        self._nodes.update(moved)

    def stat(self, path: str) -> str:
        return self._nodes[self._follow(self._check_inside(path))].kind

    def lstat(self, path: str) -> str:
        return self._nodes[self._follow(self._check_inside(path), follow_final=False)].kind
```