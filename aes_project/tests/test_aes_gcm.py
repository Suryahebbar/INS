#pytest -v

import os
import sys
import base64
import secrets
import pytest

# Ensure src is importable when running from project root
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

import aes_gcm as ag
from cryptography.exceptions import InvalidTag


def test_roundtrip_simple_text():
    pw = "Tr0ub4dor&3"
    pt = b"hello world"
    payload = ag.encrypt_message(pt, pw)
    out = ag.decrypt_message(payload, pw)
    assert out == pt


def test_wrong_password_fails():
    pw = "correct password"
    bad = "wrong password"
    pt = b"secret"
    payload = ag.encrypt_message(pt, pw)
    with pytest.raises(InvalidTag):
        ag.decrypt_message(payload, bad)


def test_edge_cases_empty_and_long():
    pw = "edgepass"
    # Empty input
    empty = b""
    payload_empty = ag.encrypt_message(empty, pw)
    out_empty = ag.decrypt_message(payload_empty, pw)
    assert out_empty == empty

    # Long input (~5MB)
    long_pt = secrets.token_bytes(5 * 1024 * 1024)
    payload_long = ag.encrypt_message(long_pt, pw)
    out_long = ag.decrypt_message(payload_long, pw)
    assert out_long == long_pt


def test_payload_structure_salt_nonce_lengths():
    pw = "structure"
    pt = b"data"
    b64 = ag.encrypt_message(pt, pw)
    raw = base64.b64decode(b64)
    assert len(raw) >= ag.KDF_SALT_SIZE + ag.GCM_NONCE_SIZE + 16
    salt = raw[:ag.KDF_SALT_SIZE]
    nonce = raw[ag.KDF_SALT_SIZE:ag.KDF_SALT_SIZE + ag.GCM_NONCE_SIZE]
    assert len(salt) == ag.KDF_SALT_SIZE
    assert len(nonce) == ag.GCM_NONCE_SIZE
