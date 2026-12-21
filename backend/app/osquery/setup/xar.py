"""
Flat macOS packages: xar archives (a header, a compressed table of contents
in XML, then the files), read and written without macOS.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import struct
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Mapping
from pathlib import Path

_MAGIC = b"xar!"
_HEADER = struct.Struct(">4sHHQQI")  # magic, header size, version, TOC size compressed and not, checksum kind
_SHA1 = 1
_MAX_TOC = 16 * 1024 * 1024


class NotAnArchive(ValueError):
    pass


def read(path: Path) -> dict[str, bytes]:
    """The files of an archive, by path. Its signature is not looked at: the
    caller has checked the whole file."""
    raw = path.read_bytes()
    try:
        magic, header_size, _version, compressed, size, _kind = _HEADER.unpack_from(raw)
        if magic != _MAGIC or size > _MAX_TOC:
            raise NotAnArchive(path.name)
        toc = ET.fromstring(zlib.decompress(raw[header_size:header_size + compressed]))
    except (struct.error, zlib.error, ET.ParseError) as exc:
        raise NotAnArchive(path.name) from exc
    heap, files = header_size + compressed, {}

    def walk(parent: ET.Element, prefix: str) -> None:
        for entry in parent.findall("file"):
            name = prefix + (entry.findtext("name") or "")
            data = entry.find("data")
            if data is not None:
                start = heap + int(data.findtext("offset") or 0)
                content = raw[start:start + int(data.findtext("length") or 0)]
                encoding = data.find("encoding")
                if encoding is not None and encoding.get("style") == "application/x-gzip":
                    content = zlib.decompress(content)
                files[name] = content
            walk(entry, name + "/")

    walk(toc.find("toc"), "")
    return files


def write(path: Path, files: Mapping[str, bytes]) -> None:
    """An archive of these files, stored as they are, folders added."""
    root = ET.Element("xar")
    toc = ET.SubElement(root, "toc")
    checksum = ET.SubElement(toc, "checksum", style="sha1")
    ET.SubElement(checksum, "size").text = "20"
    ET.SubElement(checksum, "offset").text = "0"
    folders: dict[str, ET.Element] = {"": toc}
    offset, count = 20, 0

    def entry(name: str, kind: str) -> ET.Element:
        nonlocal count
        folder, _, leaf = name.rpartition("/")
        if folder not in folders:
            folders[folder] = entry(folder, "directory")
        count += 1
        element = ET.SubElement(folders[folder], "file", id=str(count))
        ET.SubElement(element, "name").text = leaf
        ET.SubElement(element, "type").text = kind
        ET.SubElement(element, "mode").text = "0755" if kind == "directory" else "0644"
        return element

    for name, content in files.items():
        data = ET.SubElement(entry(name, "file"), "data")
        digest = hashlib.sha1(content).hexdigest()  # noqa: S324 (the format's own checksum, not a protection)
        for tag, value in (("length", len(content)), ("offset", offset), ("size", len(content))):
            ET.SubElement(data, tag).text = str(value)
        ET.SubElement(data, "encoding", style="application/octet-stream")
        for tag in ("extracted-checksum", "archived-checksum"):
            ET.SubElement(data, tag, style="sha1").text = digest
        offset += len(content)

    text = ET.tostring(root, encoding="UTF-8", xml_declaration=True)
    compressed = zlib.compress(text)
    with path.open("wb") as out:
        out.write(_HEADER.pack(_MAGIC, _HEADER.size, 1, len(compressed), len(text), _SHA1))
        out.write(compressed)
        out.write(hashlib.sha1(compressed).digest())  # noqa: S324
        for content in files.values():
            out.write(content)


def scripts_archive(files: Mapping[str, tuple[bytes, int]]) -> bytes:
    """A package's "Scripts": a compressed cpio archive (odc) of {name: (content, mode)}."""
    out = io.BytesIO()

    def add(name: str, content: bytes, mode: int, inode: int) -> None:
        encoded = name.encode() + b"\0"
        out.write(b"070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (0, inode, mode, 0, 0, 1, 0, 0, len(encoded), len(content)))
        out.write(encoded + content)

    add(".", b"", 0o040755, 1)
    for inode, (name, (content, mode)) in enumerate(files.items(), start=2):
        add(f"./{name}", content, 0o100000 | mode, inode)
    add("TRAILER!!!", b"", 0, 0)
    return gzip.compress(out.getvalue(), compresslevel=6, mtime=0)
