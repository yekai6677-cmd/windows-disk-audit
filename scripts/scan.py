"""Read-only metadata inventory for one absolute local Windows path."""
import ctypes
from ctypes import wintypes
import heapq
import re
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

SKIP = 0x400 | 0x1000 | 0x40000 | 0x400000  # reparse, offline, recall


def drive_type(anchor):
    fn = ctypes.windll.kernel32.GetDriveTypeW
    fn.argtypes = [wintypes.LPCWSTR]
    fn.restype = wintypes.UINT
    return fn(anchor)


def scan(root, summary=False):
    if re.match(r"^\\\\\?\\[a-zA-Z]:\\", str(root)):
        root = Path(str(root)[4:])
    if (os.name != "nt" or not root.is_absolute() or not re.fullmatch("[a-zA-Z]:", root.drive)
            or ".." in root.parts or ":" in str(root)[2:]):
        raise ValueError("Expected an absolute local Windows path")
    if drive_type(str(root.anchor)) not in (2, 3):
        raise ValueError("Expected a local disk")
    for path in reversed([root, *root.parents]):
        if path.lstat().st_file_attributes & SKIP:
            raise ValueError("Refusing a linked or offline path")
    if not root.is_dir():
        raise NotADirectoryError(root)

    totals = Counter()
    counts = Counter(dict(files=0, errors=0, linked_or_offline=0, extra_hardlinks=0,
                          hardlinked_files=0, sparse_or_compressed=0))
    samples = []

    def failed(path, exc):
        counts["errors"] += 1
        if len(samples) < 5:
            sample = dict(type=type(exc).__name__, errno=exc.errno)
            if not summary:
                sample["path"] = str(Path(path).relative_to(root))
            samples.append(sample)

    seen, largest, stack = set(), [], [(root, None)]
    while stack:
        here, bucket = stack.pop()
        try:
            if here.lstat().st_file_attributes & SKIP:
                counts["linked_or_offline"] += 1
                continue
            with os.scandir(here) as entries:
                # Only sort the root. Stack traversal visits top-level folders in order.
                items = sorted(entries, key=lambda e: e.name, reverse=True) if here == root else entries
                for item in items:
                    try:
                        attr = item.stat(follow_symlinks=False).st_file_attributes
                        if attr & SKIP:
                            counts["linked_or_offline"] += 1
                            continue
                        key = bucket or item.path
                        if item.is_dir(follow_symlinks=False):
                            stack.append((Path(item.path), key))
                            continue
                        st = os.stat(item.path, follow_symlinks=False)
                        if st.st_file_attributes & SKIP:
                            counts["linked_or_offline"] += 1
                            continue
                        if st.st_nlink > 1:
                            ident = (st.st_dev, st.st_ino)
                            if ident in seen:
                                counts["extra_hardlinks"] += 1
                                continue
                            seen.add(ident)
                            counts["hardlinked_files"] += 1
                        if attr & (0x200 | 0x800):
                            counts["sparse_or_compressed"] += 1
                        totals[key] += st.st_size
                        counts["files"] += 1
                        if not summary:
                            entry = (st.st_size, item.path)
                            if len(largest) < 20:
                                heapq.heappush(largest, entry)
                            elif entry > largest[0]:
                                heapq.heapreplace(largest, entry)
                    except OSError as exc:
                        failed(item.path, exc)
        except OSError as exc:
            failed(here, exc)
    result = dict(volume_bytes=shutil.disk_usage(root)._asdict(), logical_bytes=sum(totals.values()),
                  counts=counts, errors_sample=samples)
    if not summary:
        result.update(root=str(root), top=totals.most_common(30), largest=sorted(largest, reverse=True))
    return result


def main(args):
    summary = args[:1] == ["--summary"]
    if summary:
        args = args[1:]
    try:
        if len(args) != 1:
            raise ValueError("Usage: python -B scan.py [--summary] D:/")
        result = scan(Path(args[0]), summary)
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": type(exc).__name__,
                          "message": exc.strerror if isinstance(exc, OSError) else str(exc)}))
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
