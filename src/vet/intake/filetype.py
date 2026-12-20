"""Identify file types by magic bytes and flag extension mismatches.

This is deliberately small and dependency-free. It answers one question:
"do the bytes agree with the file name?" An executable renamed to .pdf or
.txt is flagged before any scanner runs.
"""

from __future__ import annotations

import os
from pathlib import Path

from vet.core.models import FileTypeInfo

_HEADER_BYTES = 4096

_OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
# CLSID {000C1084-0000-0000-C000-000000000046} stored at offset 8 of an MSI.
_MSI_CLSID = bytes.fromhex("84100C0000000000C000000000000046")

_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
)

# Extension -> file kind that the extension promises. Extensions not listed
# here are "unknown promises" and never produce a mismatch on their own.
_EXTENSION_KINDS: dict[str, str] = {
    ".exe": "pe-exe",
    ".scr": "pe-exe",
    ".com": "pe-exe",
    ".dll": "pe-dll",
    ".sys": "pe-dll",
    ".ocx": "pe-dll",
    ".cpl": "pe-dll",
    ".msi": "msi",
    ".msp": "msi",
    ".mst": "msi",
    ".zip": "zip",
    ".jar": "zip",
    ".war": "zip",
    ".whl": "zip",
    ".apk": "zip",
    ".nupkg": "zip",
    ".vsix": "zip",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".gz": "gzip",
    ".tgz": "gzip",
    ".bz2": "bzip2",
    ".xz": "xz",
    ".7z": "7z",
    ".rar": "rar",
    ".pdf": "pdf",
    ".elf": "elf",
    ".class": "java-class",
    ".py": "text",
    ".pyw": "text",
    ".ps1": "text",
    ".psm1": "text",
    ".psd1": "text",
    ".bat": "text",
    ".cmd": "text",
    ".sh": "text",
    ".bash": "text",
    ".js": "text",
    ".mjs": "text",
    ".cjs": "text",
    ".ts": "text",
    ".txt": "text",
    ".md": "text",
    ".rst": "text",
    ".json": "text",
    ".yaml": "text",
    ".yml": "text",
    ".toml": "text",
    ".ini": "text",
    ".cfg": "text",
    ".conf": "text",
    ".xml": "text",
    ".csv": "text",
    ".tsv": "text",
    ".log": "text",
    ".html": "text",
    ".htm": "text",
    ".css": "text",
    ".sql": "text",
    ".c": "text",
    ".h": "text",
    ".cpp": "text",
    ".java": "text",
    ".cs": "text",
    ".go": "text",
    ".rs": "text",
    ".rb": "text",
    ".pl": "text",
    ".php": "text",
    ".lua": "text",
}

_KIND_DESCRIPTIONS = {
    "pe-exe": "Windows PE executable",
    "pe-dll": "Windows PE dynamic-link library",
    "pe": "Windows PE image",
    "mz": "DOS/MZ executable without a PE header",
    "elf": "ELF executable or library",
    "macho": "Mach-O executable",
    "java-class": "Java class file",
    "msi": "Windows Installer package (MSI)",
    "ole": "OLE compound document",
    "zip": "ZIP archive (also JAR, wheel, Office Open XML)",
    "gzip": "gzip compressed data",
    "bzip2": "bzip2 compressed data",
    "xz": "xz compressed data",
    "7z": "7-Zip archive",
    "rar": "RAR archive",
    "pdf": "PDF document",
    "text": "text",
    "unknown": "unrecognized binary data",
}


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True  # UTF-16 text with BOM
    if b"\x00" in data:
        return False
    text = data.decode("utf-8", errors="replace")
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t\f\b")
    return printable / len(text) >= 0.95


def classify_bytes(data: bytes) -> tuple[str, str]:
    """Return (kind, description) for a file header."""
    if data.startswith(b"MZ"):
        if len(data) >= 0x40:
            pe_offset = int.from_bytes(data[0x3C:0x40], "little")
            if (
                pe_offset > 0
                and pe_offset + 24 <= len(data)
                and data[pe_offset : pe_offset + 4] == b"PE\x00\x00"
            ):
                characteristics = int.from_bytes(
                    data[pe_offset + 22 : pe_offset + 24], "little"
                )
                kind = "pe-dll" if characteristics & 0x2000 else "pe-exe"
                return kind, _KIND_DESCRIPTIONS[kind]
        return "mz", _KIND_DESCRIPTIONS["mz"]

    if data.startswith(b"\x7fELF"):
        return "elf", _KIND_DESCRIPTIONS["elf"]

    if data[:4] in _MACHO_MAGICS:
        return "macho", _KIND_DESCRIPTIONS["macho"]

    if data.startswith(b"\xca\xfe\xba\xbe"):
        # Java class files share the 0xCAFEBABE magic with Mach-O universal
        # binaries. A Java class stores minor/major version next; the major
        # version is 45 (JDK 1.1) or newer. A universal binary stores the
        # number of architectures (nfat_arch), which is small.
        if len(data) >= 8 and int.from_bytes(data[6:8], "big") >= 45:
            return "java-class", _KIND_DESCRIPTIONS["java-class"]
        return "macho", "Mach-O universal binary"

    if data.startswith(_OLE_MAGIC):
        if data[8:24] == _MSI_CLSID:
            return "msi", _KIND_DESCRIPTIONS["msi"]
        return "ole", _KIND_DESCRIPTIONS["ole"]

    if data.startswith(_ZIP_MAGICS):
        return "zip", _KIND_DESCRIPTIONS["zip"]

    if data.startswith(b"\x1f\x8b"):
        return "gzip", _KIND_DESCRIPTIONS["gzip"]
    if data.startswith(b"BZh"):
        return "bzip2", _KIND_DESCRIPTIONS["bzip2"]
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz", _KIND_DESCRIPTIONS["xz"]
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z", _KIND_DESCRIPTIONS["7z"]
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar", _KIND_DESCRIPTIONS["rar"]
    if data.startswith(b"%PDF-"):
        return "pdf", _KIND_DESCRIPTIONS["pdf"]

    if _looks_like_text(data):
        prefix = data[:4096].lstrip(b"\xef\xbb\xbf")
        if prefix.startswith(b"#!"):
            return "text", "text script (shebang)"
        return "text", "text"
    return "unknown", _KIND_DESCRIPTIONS["unknown"]


def detect_file_type(path: str | Path, filename: str | None = None) -> FileTypeInfo:
    """Classify a file from its first bytes and compare with its extension."""
    file_path = Path(path)
    name = filename if filename is not None else file_path.name
    with file_path.open("rb") as handle:
        header = handle.read(_HEADER_BYTES)

    kind, description = classify_bytes(header)
    extension = os.path.splitext(name)[1].lower() or None
    expected = _EXTENSION_KINDS.get(extension) if extension else None
    mismatch = expected is not None and kind != expected
    return FileTypeInfo(
        kind=kind,
        description=description,
        extension=extension,
        extension_mismatch=mismatch,
        expected_kind=expected,
    )
