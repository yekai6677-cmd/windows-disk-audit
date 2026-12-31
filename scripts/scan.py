"""Read-only metadata inventory for one absolute local Windows path."""
import ctypes
import heapq
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

SKIP = 0x400 | 0x1000 | 0x40000 | 0x400000  # reparse, offline, recall


def scan(root):
    if (os.name != "nt" or not root.is_absolute() or len(root.drive) != 2
            or ".." in root.parts or ":" in str(root)[2:]):
        raise ValueError("Expected an absolute local Windows path")
    if ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor)) not in (2, 3):
        raise ValueError("Expected a local disk")
    for path in reversed([root, *root.parents]):
        if path.lstat().st_file_attributes & SKIP:
            raise ValueError("Refusing a linked or offline path")
    if not root.is_dir():
        raise NotADirectoryError(root)

    totals, counts = Counter(), Counter()
    seen, largest, stack = set(), [], [(root, None)]
    while stack:
        here, bucket = stack.pop()
        try:
            if here.lstat().st_file_attributes & SKIP:
                counts["linked_or_offline"] += 1
                continue
            with os.scandir(here) as entries:
                for item in entries:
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
                        heapq.heappush(largest, (st.st_size, item.path))
                        if len(largest) > 20:
                            heapq.heappop(largest)
                    except OSError:
                        counts["errors"] += 1
        except OSError:
            counts["errors"] += 1
    return dict(root=str(root), volume_bytes=shutil.disk_usage(root)._asdict(),
                logical_bytes=sum(totals.values()), top=totals.most_common(30),
                largest=sorted(largest, reverse=True), counts=counts)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python -B scan.py D:/")
    print(json.dumps(scan(Path(sys.argv[1])), ensure_ascii=False))

