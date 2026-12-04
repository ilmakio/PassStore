#!/usr/bin/env python3
"""Re-derives the PassStore vault format v2 known-answer vectors from the format text alone.

This is the independent cross-check of the Swift implementation. It uses only the
specification at the top of PassStore/Data/Security/VaultFormatV2.swift (container, header
records, key slots, password bytes, key schedule) and of VaultFormatV2Stub.swift (the 1.x
stub), plus two standard libraries: `cryptography` (HKDF-SHA256, AES-256-GCM) and
`argon2-cffi` (Argon2id, the reference implementation, not libsodium). No PassStore code is
imported or called.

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
import unicodedata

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
TAG_SLOTS_REMOVED = 0x0004
TAG_VAULT_ID = 0x8001
TAG_KEY_EPOCH = 0x8002
TAG_KEY_ID = 0x8003
TAG_GENERATION = 0x8004
TAG_WRITER_ID = 0x8005
TAG_SAVED_AT = 0x8006
TAG_FEATURES = 0x8007
TAG_PAYLOAD_SALT = 0x8008
TAG_KEY_SLOTS = 0x8010

LABEL_SLOT_CONTEXT = b"PassStore/v2/slot-context"
LABEL_SLOT_KEY = b"PassStore/v2/slot-key"
LABEL_SLOT_COMMITMENT = b"PassStore/v2/slot-commitment"
LABEL_KEY_ID = b"PassStore/v2/key-id"
LABEL_PAYLOAD = b"PassStore/v2/payload"
LABEL_ROLLBACK = b"PassStore/v2/rollback"
LABEL_VAULT_ID_FROM_V1 = b"PassStore/v2/vault-id-from-v1"

SLOT_TYPE_PASSWORD = 1
KDF_ARGON2ID13 = 1
ZERO32 = bytes(32)  # "Z" in the key schedule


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


def password_bytes(text):
    """UTF-8(NFC(password)), nothing else."""
    data = unicodedata.normalize("NFC", text).encode("utf-8")
    assert data
    return data


def argon2id(password, salt, ops, mem_kib):
    # RFC 9106 Argon2id v1.3: no secret, no associated data, parallelism 1, 32-byte tag.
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


def password_slot(password, vault_key, vault_id, epoch, index, ops, mem_kib, salt, nonce):
    """The 117-byte body of password slot `index`."""
    kid = key_id(vault_key, vault_id)
    context = (LABEL_SLOT_CONTEXT + b"\x00" + vault_id + u32(epoch) + kid
               + bytes([index, SLOT_TYPE_PASSWORD, KDF_ARGON2ID13]) + u32(ops) + u32(mem_kib) + salt)
    kek = argon2id(password, salt, ops, mem_kib)
    commitment = hkdf(kek, ZERO32, LABEL_SLOT_COMMITMENT + b"\x00" + context, 32)
    wrap_key = hkdf(kek, ZERO32, LABEL_SLOT_KEY + b"\x00" + context, 32)
    sealed = AESGCM(wrap_key).encrypt(nonce, vault_key, context + commitment)
    body = (bytes([KDF_ARGON2ID13]) + u32(ops) + u32(mem_kib) + salt + nonce
            + commitment + sealed[:-16] + sealed[-16:])
    assert len(body) == 117
    return body


def slot_list(entries):
    """keySlots value from [(type, body), ...]."""
    assert 1 <= len(entries) <= 8
    value = bytes([len(entries)]) + b"".join(bytes([t]) + u16(len(b)) + b for t, b in entries)
    assert len(value) <= 4096
    return value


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
    records = sorted(records, key=lambda record: record[0])
    tags = [tag for tag, _ in records]
    assert len(set(tags)) == len(tags), "tags strictly increasing"
    body = b"".join(u16(tag) + u32(len(value)) + value for tag, value in records)
    assert 32 <= len(body) <= 65536
    return magic + u16(2) + u16(0) + u32(len(body)) + body


def vault_file(vault_key, vault_id, epoch, generation, writer_id, saved_at_ms, features,
               payload_salt, payload_nonce, slots_value, plaintext, extra=()):
    records = [
        (TAG_VAULT_ID, vault_id),
        (TAG_KEY_EPOCH, u32(epoch)),
        (TAG_KEY_ID, key_id(vault_key, vault_id)),
        (TAG_GENERATION, u64(generation)),
        (TAG_WRITER_ID, writer_id),
        (TAG_SAVED_AT, i64(saved_at_ms)),
        (TAG_FEATURES, encode_features(features)),
        (TAG_PAYLOAD_SALT, payload_salt),
        (TAG_KEY_SLOTS, slots_value),
    ] + list(extra)
    header = header_bytes(VAULT_MAGIC, records)
    kp = file_key(vault_key, LABEL_PAYLOAD, payload_salt, vault_id, epoch)
    sealed = AESGCM(kp).encrypt(payload_nonce, plaintext, header)
    return header + payload_nonce + sealed, header


def hexed(values):
    return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in values.items()}


def main():
    # Typed with combining marks (NFD for é, Å, ö); hashed as NFC.
    typed = "Café Ångström ☃"
    password = password_bytes(typed)
    assert typed.encode("utf-8") != password
    plaintext = b'{"vector":"PassStore vault format v2"}'

    # 1. Minimal: what 2.0 writes for a new vault. Entropy order (as the Swift code draws it):
    #    vaultID, vault key, Argon2id salt, slot nonce, payload salt, payload nonce.
    m = {
        "vault_id": seq(0x00, 16), "vault_key": seq(0x20, 32),
        "slot_salt": seq(0x40, 16), "slot_nonce": seq(0x50, 12), "kdf_ops": 2, "kdf_mem_kib": 64,
        "payload_salt": seq(0x60, 32), "payload_nonce": seq(0x80, 12),
        "writer_id": seq(0x90, 16), "generation": 1, "saved_at_ms": 1_764_806_400_123,
        "plaintext": plaintext,
    }
    vid, kv1 = m["vault_id"], m["vault_key"]
    minimal_slot = password_slot(password, kv1, vid, 1, 0, 2, 64, m["slot_salt"], m["slot_nonce"])
    minimal_slots = slot_list([(SLOT_TYPE_PASSWORD, minimal_slot)])
    minimal_file, minimal_header = vault_file(
        kv1, vid, 1, m["generation"], m["writer_id"], m["saved_at_ms"], [],
        m["payload_salt"], m["payload_nonce"], minimal_slots, plaintext,
    )

    # 2. Rotated: the minimal vault rotated to epoch 3 with a new password, under a policy whose
    #    default is 1 pass / 128 KiB; the new slot takes the larger of each field (2 / 128).
    #    Every optional record except slotsRemoved, two features, an unknown record. Entropy:
    #    (the four creation values), new vault key, salt, slot nonce, payload salt, payload nonce.
    r = {
        "new_password": "rotated-v2-password", "vault_key": seq(0xA0, 32),
        "slot_salt": seq(0xC0, 16), "slot_nonce": seq(0xD0, 12),
        "write_ops": 1, "write_mem_kib": 128, "kdf_ops": 2, "kdf_mem_kib": 128, "epoch": 3,
        "payload_salt": seq(0xE0, 32), "payload_nonce": seq(0x10, 12),
        "writer_id": seq(0x30, 16), "generation": 9,
        "saved_at_ms": -1_234,  # negative on purpose: savedAt is a signed i64
        "parent_generation": 1, "plaintext": plaintext,
    }
    features = [
        {"level": 0, "name": "example.preserve", "min_app_version": "2.1"},
        {"level": 1, "name": "example.write-only", "min_app_version": "2.2.0"},
    ]
    previous_key_id = key_id(kv1, vid)
    v1_digest = hashlib.sha256(b"a v1 vault.package").digest()
    unknown_value = b"non-critical data from a newer writer"
    rotated_slots = slot_list([(SLOT_TYPE_PASSWORD, password_slot(
        password_bytes(r["new_password"]), r["vault_key"], vid, 3, 0, 2, 128, r["slot_salt"], r["slot_nonce"]))])
    rotated_file, _ = vault_file(
        r["vault_key"], vid, 3, r["generation"], r["writer_id"], r["saved_at_ms"], features,
        r["payload_salt"], r["payload_nonce"], rotated_slots, plaintext,
        extra=[
            (TAG_PARENT_WRITE, u64(1) + m["payload_salt"]),
            (TAG_PREVIOUS_KEY_ID, previous_key_id),
            (TAG_MIGRATED_FROM, u64(41) + v1_digest + u32(1)),
            (0x0042, unknown_value),
        ],
    )

    # 3. Rollback copy under the minimal vault's key. Entropy: payload salt, payload nonce.
    b = {
        "payload_salt": seq(0x70, 32), "payload_nonce": seq(0xF0, 12),
        "generation": 1, "saved_at_ms": 1_764_806_500_000, "plaintext": b'{"vector":"rollback copy"}',
    }
    rollback_header = header_bytes(ROLLBACK_MAGIC, [
        (TAG_VAULT_ID, vid),
        (TAG_KEY_EPOCH, u32(1)),
        (TAG_KEY_ID, key_id(kv1, vid)),
        (TAG_GENERATION, u64(b["generation"])),
        (TAG_SAVED_AT, i64(b["saved_at_ms"])),
        (TAG_FEATURES, encode_features([])),
        (TAG_PAYLOAD_SALT, b["payload_salt"]),
    ])
    kr = file_key(kv1, LABEL_ROLLBACK, b["payload_salt"], vid, 1)
    rollback_file = rollback_header + b["payload_nonce"] + AESGCM(kr).encrypt(
        b["payload_nonce"], b["plaintext"], rollback_header)

    # 4. An unknown slot type. "input" is a file a newer writer produced: the minimal vault's
    #    password slot at index 0 plus a type-0x42 slot at index 1. "saved" is a plain save of it
    #    (the slot list survives byte-for-byte). "rotated" is a rotation of that to epoch 2: one
    #    new password slot, the unknown slot dropped and reported in slotsRemoved. The rotation
    #    policy's default is 3 passes / 16 KiB, so the new slot is 3 / 64.
    unknown_type = 0x42
    unknown_body = b"recovery slot written by a newer PassStore"
    with_unknown = slot_list([(SLOT_TYPE_PASSWORD, minimal_slot), (unknown_type, unknown_body)])
    u_in = {"generation": 2, "saved_at_ms": 1_764_806_600_000,
            "payload_salt": seq(0x11, 32), "payload_nonce": seq(0x33, 12)}
    input_file, _ = vault_file(kv1, vid, 1, 2, m["writer_id"], u_in["saved_at_ms"], [],
                               u_in["payload_salt"], u_in["payload_nonce"], with_unknown, plaintext)
    u_saved = {"generation": 3, "saved_at_ms": 1_764_806_700_000,
               "payload_salt": seq(0x44, 32), "payload_nonce": seq(0x66, 12)}
    saved_file, _ = vault_file(kv1, vid, 1, 3, m["writer_id"], u_saved["saved_at_ms"], [],
                               u_saved["payload_salt"], u_saved["payload_nonce"], with_unknown, plaintext,
                               extra=[(TAG_PARENT_WRITE, u64(2) + u_in["payload_salt"])])
    u_rot = {"new_password": "after-rotation-password", "vault_key": seq(0x77, 32),
             "slot_salt": seq(0x99, 16), "slot_nonce": seq(0xAA, 12),
             "write_ops": 3, "write_mem_kib": 16, "kdf_ops": 3, "kdf_mem_kib": 64, "epoch": 2,
             "generation": 4, "saved_at_ms": 1_764_806_800_000,
             "payload_salt": seq(0xBB, 32), "payload_nonce": seq(0xDD, 12)}
    rotated_unknown_slots = slot_list([(SLOT_TYPE_PASSWORD, password_slot(
        password_bytes(u_rot["new_password"]), u_rot["vault_key"], vid, 2, 0, 3, 64,
        u_rot["slot_salt"], u_rot["slot_nonce"]))])
    dropped_file, _ = vault_file(
        u_rot["vault_key"], vid, 2, 4, m["writer_id"], u_rot["saved_at_ms"], [],
        u_rot["payload_salt"], u_rot["payload_nonce"], rotated_unknown_slots, plaintext,
        extra=[
            (TAG_PARENT_WRITE, u64(3) + u_saved["payload_salt"]),
            (TAG_PREVIOUS_KEY_ID, key_id(kv1, vid)),
            (TAG_SLOTS_REMOVED, u32(2) + bytes([1, unknown_type])),
        ],
    )

    # 5. vaultID derived from a v1 key: HKDF-SHA256, salt 32 zero bytes, 16 bytes.
    v1_key = seq(0x55, 32)
    derived_vault_id = hkdf(v1_key, ZERO32, LABEL_VAULT_ID_FROM_V1, 16)

    # 6. The 1.x stub. JSON with sorted keys and no whitespace; dates are seconds since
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
        "upgradedTo": {"file": "vault.v2", "format": 2, "vaultID": vid.hex()},
    }
    stub_json = json.dumps(stub, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    vectors = {
        "generator": "vault_format_v2_vectors.py (Python cryptography + argon2-cffi)",
        "password_typed": typed,
        "password_typed_utf8": typed.encode("utf-8").hex(),
        "password_nfc_utf8": password.hex(),
        "minimal": dict(hexed(m), key_id=key_id(kv1, vid).hex(), header=minimal_header.hex(),
                        file=minimal_file.hex()),
        "rotated": dict(hexed(r), features=features, previous_key_id=previous_key_id.hex(),
                        migrated_from={"v1_write_counter": 41, "v1_package_digest": v1_digest.hex(),
                                       "migration_epoch": 1},
                        unknown_record={"tag": 0x0042, "value": unknown_value.hex()},
                        key_id=key_id(r["vault_key"], vid).hex(), file=rotated_file.hex()),
        "rollback": dict(hexed(b), file=rollback_file.hex()),
        "unknown_slot": {
            "unknown_type": unknown_type, "unknown_body": unknown_body.hex(),
            "input": dict(hexed(u_in), file=input_file.hex()),
            "saved": dict(hexed(u_saved), file=saved_file.hex()),
            "rotated": dict(hexed(u_rot), file=dropped_file.hex()),
        },
        "vault_id_from_v1": {"v1_key": v1_key.hex(), "vault_id": derived_vault_id.hex()},
        "stub": {
            "vault_id": vid.hex(), "writer_id": stub_writer,
            "saved_at_reference_seconds": stub_seconds, "json": stub_json,
        },
    }
    with open(OUTPUT, "w", encoding="utf-8") as handle:
        json.dump(vectors, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
