#!/usr/bin/env python3
"""Re-derives the PassStore vault format v2 known-answer vectors from the format text alone.

This is the independent cross-check of the Swift implementation. It uses only the
specification at the top of PassStore/Data/Security/VaultFormatV2.swift (container, header
records, key schedule) and of VaultFormatV2Stub.swift (the 1.x stub), plus two standard
libraries: `cryptography` (HKDF-SHA256, AES-256-GCM) and `argon2-cffi` (Argon2id, the reference
implementation, not libsodium). No PassStore code is imported or called.

It writes vault-format-v2-vectors.json next to itself. VaultFormatV2VectorTests rebuilds every
file in it with the Swift code from the same fixed inputs and requires identical bytes, then
opens each one.

All inputs are fixed, test-only values. The KDF parameters are deliberately tiny so the tests
stay fast; they are below the production floor, and the tests also check that the production
policy refuses them.

Usage (in a throwaway virtual environment outside the repository):

    python3 -m venv /tmp/v2-vectors && /tmp/v2-vectors/bin/pip install cryptography argon2-cffi
    /tmp/v2-vectors/bin/python -I vault_format_v2_vectors.py
"""

import hashlib
import json
import os
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT = os.path.join(HERE, "vault-format-v2-vectors.json")

VAULT_MAGIC = b"PSVAULT\n"
ROLLBACK_MAGIC = b"PSRBACK\n"

TAG_PARENT_WRITE = 0x0001
TAG_PREVIOUS_KEY_ID = 0x0002
TAG_MIGRATED_FROM = 0x0003
TAG_VAULT_ID = 0x8001
TAG_KEY_EPOCH = 0x8002
TAG_KEY_ID = 0x8003
TAG_GENERATION = 0x8004
TAG_WRITER_ID = 0x8005
TAG_SAVED_AT = 0x8006
TAG_FEATURES = 0x8007
TAG_PAYLOAD_SALT = 0x8008
TAG_PASSWORD_SLOT = 0x8010

LABEL_SLOT = b"PassStore/v2/slot"
LABEL_KEY_ID = b"PassStore/v2/key-id"
LABEL_PAYLOAD = b"PassStore/v2/payload"
LABEL_ROLLBACK = b"PassStore/v2/rollback"
LABEL_VAULT_ID_FROM_V1 = b"PassStore/v2/vault-id-from-v1"

KDF_ARGON2ID13 = 1


def seq(start, count):
    """`count` bytes start, start+1, ... (mod 256): recognisable, obviously not secret."""
    return bytes((start + i) % 256 for i in range(count))


def u16(value):
    return struct.pack(">H", value)


def u32(value):
    return struct.pack(">I", value)


def u64(value):
    return struct.pack(">Q", value)


def i64(value):
    return struct.pack(">q", value)


def argon2id(password, salt, ops, mem_kib):
    # Argon2id v1.3, parallelism 1, 32-byte output: what libsodium's crypto_pwhash computes
    # for opslimit = ops and memlimit = mem_kib * 1024 bytes.
    return hash_secret_raw(
        secret=password, salt=salt, time_cost=ops, memory_cost=mem_kib,
        parallelism=1, hash_len=32, type=Type.ID, version=19,
    )


def hkdf(ikm, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def key_id(vault_key, vault_id):
    return hkdf(vault_key, vault_id, LABEL_KEY_ID, 16)


def file_key(vault_key, label, payload_salt, vault_id, epoch):
    return hkdf(vault_key, payload_salt, label + b"\x00" + vault_id + u32(epoch), 32)


def slot_aad(vault_id, epoch, kid, ops, mem_kib, salt):
    return (LABEL_SLOT + b"\x00" + vault_id + u32(epoch) + kid
            + bytes([KDF_ARGON2ID13]) + u32(ops) + u32(mem_kib) + salt)


def make_slot(password, vault_key, vault_id, epoch, ops, mem_kib, salt, nonce):
    kek = argon2id(password, salt, ops, mem_kib)
    kid = key_id(vault_key, vault_id)
    aad = slot_aad(vault_id, epoch, kid, ops, mem_kib, salt)
    sealed = AESGCM(kek).encrypt(nonce, vault_key, aad)
    wrapped, tag = sealed[:-16], sealed[-16:]
    value = bytes([KDF_ARGON2ID13]) + u32(ops) + u32(mem_kib) + salt + nonce + wrapped + tag
    assert len(value) == 85
    return value, {"kek": kek.hex(), "slot_aad": aad.hex()}


def encode_features(features):
    assert len(features) <= 64
    names = [f["name"].encode("ascii") for f in features]
    assert names == sorted(names) and len(set(names)) == len(names)
    out = bytes([len(features)])
    for feature in features:
        name = feature["name"].encode("ascii")
        version = feature["min_app_version"].encode("ascii")
        out += bytes([feature["level"], len(name)]) + name + bytes([len(version)]) + version
    return out


def header_bytes(magic, records):
    tags = [tag for tag, _ in records]
    assert tags == sorted(tags) and len(set(tags)) == len(tags), "tags strictly increasing"
    body = b"".join(u16(tag) + u32(len(value)) + value for tag, value in records)
    assert 32 <= len(body) <= 65536
    return magic + u16(2) + u16(0) + u32(len(body)) + body


def seal_file(header, key, nonce, plaintext):
    sealed = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + nonce + sealed


def vault_vector(password, inputs, slot_inputs, extra_records):
    vid, epoch, kv = inputs["vault_id"], inputs["epoch"], inputs["vault_key"]
    slot, slot_derived = make_slot(password, kv, vid, epoch, **slot_inputs)
    kid = key_id(kv, vid)
    records = [
        (TAG_VAULT_ID, vid),
        (TAG_KEY_EPOCH, u32(epoch)),
        (TAG_KEY_ID, kid),
        (TAG_GENERATION, u64(inputs["generation"])),
        (TAG_WRITER_ID, inputs["writer_id"]),
        (TAG_SAVED_AT, i64(inputs["saved_at_ms"])),
        (TAG_FEATURES, encode_features(inputs["features"])),
        (TAG_PAYLOAD_SALT, inputs["payload_salt"]),
        (TAG_PASSWORD_SLOT, slot),
    ] + extra_records
    records.sort(key=lambda record: record[0])
    header = header_bytes(VAULT_MAGIC, records)
    kp = file_key(kv, LABEL_PAYLOAD, inputs["payload_salt"], vid, epoch)
    data = seal_file(header, kp, inputs["payload_nonce"], inputs["plaintext"])
    return data, dict(slot_derived, key_id=kid.hex(), payload_key=kp.hex(), header=header.hex())


def main():
    password_text = "pass-v2 äß ☃ vector"  # non-ASCII on purpose: UTF-8, no normalisation
    password = password_text.encode("utf-8")
    plaintext = b'{"vector":"PassStore vault format v2"}'

    # 1. Minimal: what 2.0 writes for a new vault. Entropy order (as the Swift code draws it):
    #    vaultID, vault key, Argon2id salt, slot nonce, payload salt, payload nonce.
    minimal = {
        "vault_id": seq(0x00, 16), "vault_key": seq(0x20, 32),
        "slot_salt": seq(0x40, 16), "slot_nonce": seq(0x50, 12),
        "payload_salt": seq(0x60, 32), "payload_nonce": seq(0x80, 12),
        "writer_id": seq(0x90, 16), "epoch": 1, "generation": 1,
        "saved_at_ms": 1_764_806_400_123, "features": [], "plaintext": plaintext,
        "kdf_ops": 2, "kdf_mem_kib": 64,
    }
    minimal_file, minimal_derived = vault_vector(
        password, minimal,
        dict(ops=2, mem_kib=64, salt=minimal["slot_salt"], nonce=minimal["slot_nonce"]),
        [],
    )

    # 2. Rotated: the vault above after a key rotation to epoch 3 with a new password, with every
    #    optional record, two features and an unknown non-critical record. Entropy order:
    #    (the minimal vault's four creation values), new vault key, Argon2id salt, slot nonce,
    #    payload salt, payload nonce.
    new_password_text = "rotated-v2-password"
    new_password = new_password_text.encode("utf-8")
    rotated = {
        "vault_id": minimal["vault_id"], "vault_key": seq(0xA0, 32),
        "slot_salt": seq(0xC0, 16), "slot_nonce": seq(0xD0, 12),
        "payload_salt": seq(0xE0, 32), "payload_nonce": seq(0x10, 12),
        "writer_id": seq(0x30, 16), "epoch": 3, "generation": 9,
        "saved_at_ms": -1_234,  # negative on purpose: savedAt is a signed i64
        "features": [
            {"level": 0, "name": "example.preserve", "min_app_version": "2.1"},
            {"level": 1, "name": "example.write-only", "min_app_version": "2.2.0"},
        ],
        "plaintext": plaintext,
    }
    previous_key_id = key_id(minimal["vault_key"], minimal["vault_id"])
    v1_digest = hashlib.sha256(b"a v1 vault.package").digest()
    unknown_value = b"non-critical data from a newer writer"
    extra = [
        (TAG_PARENT_WRITE, u64(1) + minimal["payload_salt"]),
        (TAG_PREVIOUS_KEY_ID, previous_key_id),
        (TAG_MIGRATED_FROM, u64(41) + v1_digest + u32(1)),
        (0x0042, unknown_value),
    ]
    rotated_file, rotated_derived = vault_vector(
        new_password, rotated,
        dict(ops=1, mem_kib=32, salt=rotated["slot_salt"], nonce=rotated["slot_nonce"]),
        extra,
    )

    # 3. Rollback copy under the minimal vault's key. Entropy order: payload salt, payload nonce.
    rollback = {
        "payload_salt": seq(0x70, 32), "payload_nonce": seq(0xF0, 12),
        "generation": 1, "saved_at_ms": 1_764_806_500_000,
    }
    rollback_records = [
        (TAG_VAULT_ID, minimal["vault_id"]),
        (TAG_KEY_EPOCH, u32(1)),
        (TAG_KEY_ID, key_id(minimal["vault_key"], minimal["vault_id"])),
        (TAG_GENERATION, u64(rollback["generation"])),
        (TAG_SAVED_AT, i64(rollback["saved_at_ms"])),
        (TAG_FEATURES, encode_features([])),
        (TAG_PAYLOAD_SALT, rollback["payload_salt"]),
    ]
    rollback_header = header_bytes(ROLLBACK_MAGIC, rollback_records)
    kr = file_key(minimal["vault_key"], LABEL_ROLLBACK, rollback["payload_salt"], minimal["vault_id"], 1)
    rollback_plaintext = b'{"vector":"rollback copy"}'
    rollback_file = seal_file(rollback_header, kr, rollback["payload_nonce"], rollback_plaintext)

    # 4. vaultID derived from a v1 key: HKDF-SHA256, no salt, 16 bytes.
    v1_key = seq(0x55, 32)
    derived_vault_id = hkdf(v1_key, None, LABEL_VAULT_ID_FROM_V1, 16)

    # 5. The 1.x stub. JSON with sorted keys and no whitespace; dates are seconds since
    #    2001-01-01, whole numbers.
    stub_writer = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
    stub_seconds = 786_000_000
    stub = {
        "envelope": {"ciphertext": "", "createdAt": stub_seconds, "nonce": "", "tag": "", "version": 2},
        "metadata": {
            "biometricUnlockEnabled": True, "lastWriterID": stub_writer, "updatedAt": stub_seconds,
            "version": 2, "writeCounter": 2 ** 52,
            "wrappedVaultKey": {
                "ciphertext": "", "iterations": 1, "kdfAlgorithm": "argon2id",
                "memoryLimit": 8192, "nonce": "", "salt": "", "tag": "",
            },
        },
        "notice": "This vault was upgraded to the PassStore 2 format. Its data is in vault.v2. "
                  "Open it with PassStore 2.0 or later.",
        "upgradedTo": {"file": "vault.v2", "format": 2, "vaultID": minimal["vault_id"].hex()},
    }
    stub_json = json.dumps(stub, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def hexed(values):
        return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in values.items()}

    vectors = {
        "generator": "vault_format_v2_vectors.py (Python cryptography + argon2-cffi)",
        "password": password_text,
        "password_utf8": password.hex(),
        "new_password": new_password_text,
        "minimal": {
            "inputs": hexed(minimal), "derived": minimal_derived, "file": minimal_file.hex(),
        },
        "rotated": {
            "inputs": hexed(rotated), "kdf_ops": 1, "kdf_mem_kib": 32,
            "previous_key_id": previous_key_id.hex(), "parent_generation": 1,
            "migrated_from": {"v1_write_counter": 41, "v1_package_digest": v1_digest.hex(), "migration_epoch": 1},
            "unknown_record": {"tag": 0x0042, "value": unknown_value.hex()},
            "derived": rotated_derived, "file": rotated_file.hex(),
        },
        "rollback": {
            "inputs": hexed(rollback), "plaintext": rollback_plaintext.hex(),
            "payload_key": kr.hex(), "file": rollback_file.hex(),
        },
        "vault_id_from_v1": {"v1_key": v1_key.hex(), "vault_id": derived_vault_id.hex()},
        "stub": {
            "vault_id": minimal["vault_id"].hex(), "writer_id": stub_writer,
            "saved_at_reference_seconds": stub_seconds, "json": stub_json,
        },
    }
    with open(OUTPUT, "w", encoding="utf-8") as handle:
        json.dump(vectors, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
