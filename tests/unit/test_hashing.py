from __future__ import annotations

from vet.intake.hashing import Hasher, hash_bytes, hash_file


def test_known_vectors_for_abc():
    hashes = hash_bytes(b"abc")
    assert hashes.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hashes.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert hashes.md5 == "900150983cd24fb0d6963f7d28e17f72"


def test_known_vectors_for_empty_input():
    hashes = hash_bytes(b"")
    assert hashes.sha256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert hashes.sha1 == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert hashes.md5 == "d41d8cd98f00b204e9800998ecf8427e"


def test_hash_file_matches_hash_bytes_regardless_of_chunk_size(tmp_path):
    data = bytes(range(256)) * 37
    path = tmp_path / "blob.bin"
    path.write_bytes(data)
    expected = hash_bytes(data)
    assert hash_file(path) == expected
    assert hash_file(path, chunk_size=7) == expected
    assert hash_file(path, chunk_size=1) == expected


def test_incremental_hasher_matches_one_shot():
    hasher = Hasher()
    for part in (b"ab", b"c", b""):
        hasher.update(part)
    assert hasher.hexdigests() == hash_bytes(b"abc")
