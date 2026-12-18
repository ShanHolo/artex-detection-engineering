"""Read bounded, unlabelled WEB01 controls into memory with fls and icat."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
from typing import NamedTuple

# The separately verified WEB01 VHD is a raw image with 512-byte sectors.
IMAGE_SIZE = 136367309312
DISK = ["-i", "raw", "-o", "237568", "-f", "ntfs"]
TARGET = 128
MAX_READS = 390
LABELS = ("system32-exe", "system32-dll", "framework-aspx", "framework-ashx")
FRAMEWORK_ROOTS = {"framework", "framework64"}
FRAMEWORK_AREAS = {"asp.netwebadminfiles", "config"}


class Entry(NamedTuple):
    name: str
    address: str
    size: int


def require(ok, message):
    if not ok:
        raise ValueError(message)


def entries(image, directory, *, recursive=False):
    """Use only allocated directory indexes and unnamed NTFS data attributes."""
    args = ["fls", *DISK, "-u", "-m", "/"]
    if recursive:
        args.append("-r")
    proc = subprocess.run([*args, str(image), str(directory)], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for line in proc.stdout.splitlines():
        fields = line.decode("utf-8", "replace").split("|")
        if len(fields) != 11:
            continue
        _, name, address, mode, _, _, size, *_ = fields
        if not name.startswith("/") or ":" in name or "\\" in name:
            continue
        name = name[1:].casefold()
        if any(part in ("", ".", "..") for part in name.split("/")):
            continue
        if ((mode.startswith("d/d") and re.fullmatch(r"\d+-144-\d+", address))
                or (mode.startswith("r/r") and re.fullmatch(r"\d+-128-\d+", address))):
            yield Entry(name, address, int(size))


def directory(items, name):
    hits = [e.address.split("-")[0] for e in items if e.name == name and "-144-" in e.address]
    require(len(hits) == 1, "Missing or ambiguous Windows directory")
    return hits[0]


def classify(entry, framework):
    if "-128-" not in entry.address:
        return None
    parts = entry.name.split("/")
    suffix = parts[-1].rsplit(".", 1)[-1]
    if framework:
        if (len(parts) >= 4 and parts[0] in FRAMEWORK_ROOTS and parts[1] == "v4.0.30319"
                and parts[2] in FRAMEWORK_AREAS and suffix in ("aspx", "ashx")
                and 0 < entry.size <= 128 * 1024):
            return "framework-" + suffix
    elif len(parts) == 1 and suffix in ("exe", "dll") and 8192 <= entry.size <= 1024 * 1024:
        return "system32-" + suffix
    return None


def candidates(image):
    windows = directory(entries(image, 5), "windows")
    children = list(entries(image, windows))
    groups = {label: [] for label in LABELS}
    for path, framework in [("system32", False), ("microsoft.net", True)]:
        for entry in entries(image, directory(children, path), recursive=framework):
            label = classify(entry, framework)
            if label:
                groups[label].append(entry)
    return groups


def read_entry(image, entry):
    # Pass numeric NTFS attributes as separate arguments. Never open a sample by path.
    require(re.fullmatch(r"\d+-128-\d+", entry.address) and 0 < entry.size <= 1024 * 1024,
            "Unexpected NTFS data attribute or size")
    command = ["icat", *DISK, str(image), entry.address]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        data = proc.stdout.read(entry.size + 1)
        if len(data) != entry.size:
            proc.kill()
            raise ValueError("Unexpected number of bytes from icat")
        require(proc.wait() == 0, "Unreadable NTFS attribute")
    return data


def is_pe(data):
    """Check DOS, PE signature, executable flag and in-file header bounds."""
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    start = struct.unpack_from("<I", data, 60)[0]
    if not 64 <= start <= len(data) - 26 or data[start:start+4] != b"PE\x00\x00":
        return False
    sections = struct.unpack_from("<H", data, start + 6)[0]
    optional, flags, magic = struct.unpack_from("<HHH", data, start + 20)
    return (0 < sections <= 96 and optional >= 2 and magic in (0x10B, 0x20B)
            and bool(flags & 2) and start + 24 + optional + sections * 40 <= len(data))


def selection(groups, read, stats):
    seen = set()
    reads = 0
    fingerprint = hashlib.sha256()
    for label in LABELS:
        count = Counter(candidates=len(groups[label]), reads=0, duplicates=0, rejected_headers=0, selected=0)
        stats["groups"][label] = count
        pe = label.startswith("system32-")
        for entry in sorted(groups[label], key=lambda x: (hashlib.sha256(x.name.encode()).digest(), x)):
            if pe and count["selected"] == TARGET:
                break
            require(reads < MAX_READS, "Control read budget exceeded")
            data = read(entry)
            reads += 1
            count["reads"] += 1
            if pe and not is_pe(data):
                count["rejected_headers"] += 1
                continue
            digest = hashlib.sha256(data).digest()
            if digest in seen:
                count["duplicates"] += 1
                continue
            seen.add(digest)
            count["selected"] += 1
            fingerprint.update(label.encode("ascii") + b"\x00" + digest)
            yield label, data
        if pe:
            require(count["selected"] == TARGET, "Insufficient distinct PE controls")
    stats.update(selected=len(seen), reads=reads, corpus_sha256=fingerprint.hexdigest())


def reference(image_path, *, metadata=None):
    """Yield (category, bytes) for unlabelled controls. Consume the iterator fully."""
    image = Path(image_path).resolve(strict=True)
    require(image.is_file() and image.stat().st_size == IMAGE_SIZE, "Expected the complete WEB01 image")
    stats = {} if metadata is None else metadata
    stats.update(groups={}, sector_offset=237568, status="unlabelled")
    yield from selection(candidates(image), lambda e: read_entry(image, e), stats)


def summary(image_path):
    stats = {}
    for _ in reference(image_path, metadata=stats):
        pass
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--check", type=Path, help="Compare the summary with a saved JSON report")
    args = parser.parse_args()
    result = summary(args.image)
    if args.check:
        require(json.loads(args.check.read_bytes()) == result, "Reference summary changed")
    print(json.dumps(result, indent=2, sort_keys=True))

