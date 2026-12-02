"""
SPDX-FileCopyrightText: 2026 lokey0905
SPDX-License-Identifier: GPL-3.0-or-later

Unit tests for Xiaomi RSA public-key normalization and LK replacement.
"""

from __future__ import annotations

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import namedtype, univ

from lkpatcher.xiaomi import (
    RSA2048_MODULUS_SIZE,
    STOCK_XIAOMI_UNLOCK_MODULUS,
    XiaomiKeyError,
    load_rsa_modulus,
    normalize_rsa_modulus,
    replace_unique_modulus,
)


class _TestRSAPublicKey(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('modulus', univ.Integer()),
        namedtype.NamedType('publicExponent', univ.Integer()),
    )


class _TestAlgorithmIdentifier(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', univ.ObjectIdentifier()),
        namedtype.OptionalNamedType('parameters', univ.Any()),
    )


class _TestSubjectPublicKeyInfo(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', _TestAlgorithmIdentifier()),
        namedtype.NamedType('subjectPublicKey', univ.BitString()),
    )


def _make_modulus(first: int, seed: int) -> bytes:
    modulus = bytearray(RSA2048_MODULUS_SIZE)
    modulus[0] = first
    for index in range(1, RSA2048_MODULUS_SIZE - 1):
        modulus[index] = (index * 37 + seed) & 0xFF
    modulus[-1] = 0xD3
    return bytes(modulus)


def _pkcs1_der(modulus: bytes, exponent: int = 65537) -> bytes:
    key = _TestRSAPublicKey()
    key['modulus'] = int.from_bytes(modulus, byteorder='big')
    key['publicExponent'] = exponent
    return der_encode(key)


def _pem(label: str, der: bytes) -> bytes:
    encoded = base64.b64encode(der).decode('ascii')
    lines = [
        encoded[index : index + 64]
        for index in range(0, len(encoded), 64)
    ]
    body = '\n'.join(lines)
    return (
        f'-----BEGIN {label}-----\n{body}\n-----END {label}-----\n'
    ).encode('ascii')


def _pkcs1_pem(modulus: bytes, exponent: int = 65537) -> bytes:
    return _pem('RSA PUBLIC KEY', _pkcs1_der(modulus, exponent))


def _spki_pem(
    modulus: bytes,
    exponent: int = 65537,
    algorithm_oid: str = '1.2.840.113549.1.1.1',
) -> bytes:
    info = _TestSubjectPublicKeyInfo()
    info['algorithm']['algorithm'] = univ.ObjectIdentifier(algorithm_oid)
    info['algorithm']['parameters'] = der_encode(univ.Null(''))
    info['subjectPublicKey'] = univ.BitString.fromOctetString(
        _pkcs1_der(modulus, exponent)
    )
    return _pem('PUBLIC KEY', der_encode(info))


class NormalizeRsaModulusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.modulus = _make_modulus(0xC1, 11)

    def test_accepts_raw_big_endian_modulus(self) -> None:
        self.assertEqual(normalize_rsa_modulus(self.modulus), self.modulus)

    def test_accepts_512_character_hex_text(self) -> None:
        text = self.modulus.hex().upper().encode('ascii')
        self.assertEqual(normalize_rsa_modulus(text), self.modulus)

    def test_accepts_hex_text_with_ascii_whitespace(self) -> None:
        text = '\r\n'.join(
            self.modulus.hex()[index : index + 64]
            for index in range(0, RSA2048_MODULUS_SIZE * 2, 64)
        ).encode('ascii')
        self.assertEqual(normalize_rsa_modulus(text), self.modulus)

    def test_accepts_pkcs1_rsa_public_key_pem(self) -> None:
        self.assertEqual(
            normalize_rsa_modulus(_pkcs1_pem(self.modulus)), self.modulus
        )

    def test_accepts_spki_public_key_pem(self) -> None:
        self.assertEqual(
            normalize_rsa_modulus(_spki_pem(self.modulus)), self.modulus
        )

    def test_rejects_private_key_pem_without_decoding_it(self) -> None:
        private_key = (
            b'-----BEGIN PRIVATE KEY-----\n'
            b'not-even-base64\n'
            b'-----END PRIVATE KEY-----\n'
        )
        with self.assertRaisesRegex(XiaomiKeyError, 'Private keys'):
            normalize_rsa_modulus(private_key)

    def test_rejects_rsa_private_key_pem(self) -> None:
        private_key = (
            b'-----BEGIN RSA PRIVATE KEY-----\n'
            b'AAAA\n'
            b'-----END RSA PRIVATE KEY-----\n'
        )
        with self.assertRaisesRegex(XiaomiKeyError, 'Private keys'):
            normalize_rsa_modulus(private_key)

    def test_rejects_non_65537_public_exponent(self) -> None:
        with self.assertRaisesRegex(XiaomiKeyError, '65537'):
            normalize_rsa_modulus(_pkcs1_pem(self.modulus, exponent=3))

    def test_rejects_non_rsa_spki(self) -> None:
        with self.assertRaisesRegex(XiaomiKeyError, 'not an RSA key'):
            normalize_rsa_modulus(
                _spki_pem(self.modulus, algorithm_oid='1.2.840.10045.2.1')
            )

    def test_rejects_2047_bit_raw_modulus(self) -> None:
        modulus = bytes([0x7F]) + self.modulus[1:]
        with self.assertRaisesRegex(XiaomiKeyError, '2048-bit width'):
            normalize_rsa_modulus(modulus)

    def test_rejects_even_raw_modulus(self) -> None:
        modulus = self.modulus[:-1] + b'\xD2'
        with self.assertRaisesRegex(XiaomiKeyError, 'must be odd'):
            normalize_rsa_modulus(modulus)

    def test_rejects_unsupported_input_length(self) -> None:
        with self.assertRaises(XiaomiKeyError):
            normalize_rsa_modulus(b'deadbeef')

    def test_loads_modulus_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'public-key.pem'
            path.write_bytes(_spki_pem(self.modulus))
            self.assertEqual(load_rsa_modulus(path), self.modulus)

    def test_stock_modulus_has_expected_shape_and_digest(self) -> None:
        self.assertEqual(len(STOCK_XIAOMI_UNLOCK_MODULUS), 256)
        self.assertEqual(
            hashlib.sha256(STOCK_XIAOMI_UNLOCK_MODULUS).hexdigest(),
            'c21c6c4f9b5365facac2287fc27a22e0279b828fbcfb574ac852600c62b5ca44',
        )


class ReplaceUniqueModulusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stock = _make_modulus(0xC1, 11)
        self.replacement = _make_modulus(0xD1, 29)

    def test_replaces_one_exact_occurrence_without_changing_size(self) -> None:
        payload = b'prefix' + self.stock + b'suffix'
        patched, offset = replace_unique_modulus(
            payload, self.stock, self.replacement
        )

        self.assertEqual(offset, len(b'prefix'))
        self.assertEqual(len(patched), len(payload))
        self.assertEqual(patched, b'prefix' + self.replacement + b'suffix')

    def test_rejects_missing_stock_modulus(self) -> None:
        with self.assertRaisesRegex(XiaomiKeyError, 'found 0'):
            replace_unique_modulus(
                b'no stock key here', self.stock, self.replacement
            )

    def test_rejects_duplicate_stock_modulus(self) -> None:
        payload = self.stock + b'gap' + self.stock
        with self.assertRaisesRegex(XiaomiKeyError, 'multiple occurrences'):
            replace_unique_modulus(payload, self.stock, self.replacement)

    def test_rejects_overlapping_duplicate_stock_modulus(self) -> None:
        stock = b'\xFF' * RSA2048_MODULUS_SIZE
        replacement = _make_modulus(0xD1, 29)
        payload = b'\xFF' * (RSA2048_MODULUS_SIZE + 1)
        with self.assertRaisesRegex(XiaomiKeyError, 'multiple occurrences'):
            replace_unique_modulus(payload, stock, replacement)

    def test_rejects_payload_containing_replacement_modulus(self) -> None:
        payload = self.stock + b'gap' + self.replacement
        with self.assertRaisesRegex(XiaomiKeyError, 'already present'):
            replace_unique_modulus(payload, self.stock, self.replacement)

    def test_rejects_identical_stock_and_replacement_modulus(self) -> None:
        with self.assertRaisesRegex(XiaomiKeyError, 'identical'):
            replace_unique_modulus(self.stock, self.stock, self.stock)


if __name__ == '__main__':
    unittest.main()
