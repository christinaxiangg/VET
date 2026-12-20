from __future__ import annotations

import pytest

from vet.intake.filetype import classify_bytes, detect_file_type

MSI_HEADER = bytes.fromhex("D0CF11E0A1B11AE1") + bytes.fromhex("84100C0000000000C000000000000046")


def pe_bytes(*, dll: bool = False, pe_offset: int = 0x80) -> bytes:
    data = bytearray(pe_offset + 0x40)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = pe_offset.to_bytes(4, "little")
    data[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    characteristics = 0x2000 if dll else 0x0102
    data[pe_offset + 22 : pe_offset + 24] = characteristics.to_bytes(2, "little")
    return bytes(data)


def detect(tmp_path, data: bytes, filename: str):
    path = tmp_path / filename
    path.write_bytes(data)
    return detect_file_type(path)


def test_pe_exe_with_exe_extension(tmp_path):
    info = detect(tmp_path, pe_bytes(), "setup.exe")
    assert info.kind == "pe-exe"
    assert info.extension == ".exe"
    assert info.extension_mismatch is False
    assert "executable" in info.description.lower()


def test_pe_dll_with_dll_extension(tmp_path):
    info = detect(tmp_path, pe_bytes(dll=True), "helper.dll")
    assert info.kind == "pe-dll"
    assert info.extension_mismatch is False


def test_pe_renamed_to_pdf_is_flagged(tmp_path):
    info = detect(tmp_path, pe_bytes(), "invoice.pdf")
    assert info.kind == "pe-exe"
    assert info.extension == ".pdf"
    assert info.extension_mismatch is True
    assert info.expected_kind == "pdf"


def test_exe_that_is_actually_dll_is_flagged(tmp_path):
    info = detect(tmp_path, pe_bytes(dll=True), "tool.exe")
    assert info.kind == "pe-dll"
    assert info.extension_mismatch is True
    assert info.expected_kind == "pe-exe"


def test_zip_archive_and_jar_are_not_mismatches(tmp_path):
    payload = b"PK\x03\x04" + b"\x00" * 64
    assert detect(tmp_path, payload, "tool.zip").extension_mismatch is False
    jar = detect(tmp_path, payload, "library.jar")
    assert jar.kind == "zip"
    assert jar.extension_mismatch is False


def test_zip_renamed_to_exe_is_flagged(tmp_path):
    info = detect(tmp_path, b"PK\x03\x04" + b"\x00" * 32, "tool.exe")
    assert info.kind == "zip"
    assert info.extension_mismatch is True
    assert info.expected_kind == "pe-exe"


def test_msi_detected_by_clsid(tmp_path):
    info = detect(tmp_path, MSI_HEADER + b"\x00" * 64, "installer.msi")
    assert info.kind == "msi"
    assert info.extension_mismatch is False
    assert detect(tmp_path, MSI_HEADER + b"\x00" * 64, "installer.zip").extension_mismatch is True


def test_generic_ole_is_not_msi(tmp_path):
    data = bytes.fromhex("D0CF11E0A1B11AE1") + b"\x00" * 64
    assert detect(tmp_path, data, "legacy.doc").kind == "ole"


def test_mz_without_pe_header(tmp_path):
    data = b"MZ" + b"\x00" * 100
    info = detect(tmp_path, data, "old.exe")
    assert info.kind == "mz"
    assert info.extension_mismatch is True


def test_pdf_detection(tmp_path):
    info = detect(tmp_path, b"%PDF-1.7\n...", "manual.pdf")
    assert info.kind == "pdf"
    assert info.extension_mismatch is False


def test_text_and_script_detection(tmp_path):
    assert detect(tmp_path, b"hello world\n", "notes.txt").kind == "text"
    script = detect(tmp_path, b"#!/bin/sh\necho hi\n", "install.sh")
    assert script.kind == "text"
    assert "script" in script.description
    assert script.extension_mismatch is False


def test_text_renamed_to_exe_is_flagged(tmp_path):
    info = detect(tmp_path, b"just some text\n", "totally.exe")
    assert info.kind == "text"
    assert info.extension_mismatch is True


def test_utf16_text_with_bom_is_text(tmp_path):
    data = "hello".encode("utf-16")
    assert detect(tmp_path, data, "notes.txt").kind == "text"


def test_archive_formats(tmp_path):
    assert classify_bytes(b"\x1f\x8b\x08\x00")[0] == "gzip"
    assert classify_bytes(b"BZh91AY&SY")[0] == "bzip2"
    assert classify_bytes(b"\xfd7zXZ\x00\x00")[0] == "xz"
    assert classify_bytes(b"7z\xbc\xaf\x27\x1c\x00")[0] == "7z"
    assert classify_bytes(b"Rar!\x1a\x07\x00")[0] == "rar"
    assert classify_bytes(b"\x7fELF\x02\x01\x01")[0] == "elf"


def test_java_class_is_not_confused_with_macho(tmp_path):
    java_class = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 16
    assert detect(tmp_path, java_class, "Main.class").kind == "java-class"
    fat_macho = b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 16
    assert classify_bytes(fat_macho)[0] == "macho"


def test_unknown_extension_never_flags_mismatch(tmp_path):
    info = detect(tmp_path, pe_bytes(), "payload.dat")
    assert info.kind == "pe-exe"
    assert info.extension == ".dat"
    assert info.expected_kind is None
    assert info.extension_mismatch is False


def test_empty_file_is_unknown(tmp_path):
    info = detect(tmp_path, b"", "empty.bin")
    assert info.kind == "unknown"
    assert info.extension_mismatch is False


def test_binary_garbage_is_unknown(tmp_path):
    info = detect(tmp_path, bytes(range(256)) * 4, "blob.bin")
    assert info.kind == "unknown"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (b"\x7fELF", "elf"),
        (b"\xfe\xed\xfa\xce", "macho"),
        (b"\xcf\xfa\xed\xfe", "macho"),
        (b"PK\x05\x06", "zip"),
    ],
)
def test_more_magics(header, expected):
    assert classify_bytes(header + b"\x00" * 16)[0] == expected
