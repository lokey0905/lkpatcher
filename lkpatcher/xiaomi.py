"""
SPDX-FileCopyrightText: 2026 lokey0905
SPDX-License-Identifier: GPL-3.0-or-later
"""

from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path
from typing import Final

from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.type import namedtype, univ

from lkpatcher.exceptions import LkPatcherError

RSA2048_MODULUS_SIZE: Final[int] = 256
RSA_PUBLIC_EXPONENT: Final[int] = 65537
STOCK_XIAOMI_UNLOCK_MODULUS: Final[bytes] = bytes.fromhex(
    'b7fbcde320b827e34f0d13c40ec5c8abbc13f0288d9a7c16731ed3e5d4c2d7798'
    '804fdf3938be1fa0868dae6788f30b5530679bfcfe00661238d8e9fc32588c676f9'
    '64a575f4438ccc97ef2d4476c3655bd5da7e50aabfdb998d3235181d9a1edcbcf4'
    '9f866ddf6bf2856318edc49bdf151bd2ed7b438945029a3a73755682d0b0669915'
    'fa3317dd7d57d06f51a34921460ba7cf3cd83cb7b5f62195dbbe4e5ba876bb41d'
    '3dc3d29c07317a190d205853c6a081d1807e7fcc271c1ea811b105d855c2df1608'
    'ed5e6393ee7739f8b04e271652d68d37bc9d975e614bcc71e77e1e051ba9e51ee'
    '9d3e55e1a5ba05fcf18620e96f4a5b21717239165ba135fb5041'
)
_RSA_ENCRYPTION_OID: Final[str] = '1.2.840.113549.1.1.1'
_HEX_MODULUS_RE: Final[re.Pattern[str]] = re.compile(
    rf'[0-9a-fA-F]{{{RSA2048_MODULUS_SIZE * 2}}}'
)
_PEM_RE: Final[re.Pattern[str]] = re.compile(
    r'-----BEGIN ([A-Z0-9 ]+)-----\s*'
    r'([A-Za-z0-9+/=\s]+?)\s*'
    r'-----END \1-----',
    re.DOTALL,
)


class XiaomiKeyError(LkPatcherError):
    """Raised when a Xiaomi unlock public key or patch is invalid."""


class _RSAPublicKey(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('modulus', univ.Integer()),
        namedtype.NamedType('publicExponent', univ.Integer()),
    )


class _AlgorithmIdentifier(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', univ.ObjectIdentifier()),
        namedtype.OptionalNamedType('parameters', univ.Any()),
    )


class _SubjectPublicKeyInfo(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', _AlgorithmIdentifier()),
        namedtype.NamedType('subjectPublicKey', univ.BitString()),
    )


def _validate_modulus(modulus: bytes) -> bytes:
    if len(modulus) != RSA2048_MODULUS_SIZE:
        raise XiaomiKeyError(
            'RSA modulus must be exactly 256 bytes (2048 bits)'
        )
    if modulus[0] & 0x80 == 0:
        raise XiaomiKeyError('RSA modulus must have an exact 2048-bit width')
    if modulus[-1] & 1 == 0:
        raise XiaomiKeyError('RSA modulus must be odd')
    return modulus


def _decode_rsa_public_key(der: bytes) -> bytes:
    try:
        key, trailing = der_decode(der, asn1Spec=_RSAPublicKey())
        if trailing:
            raise XiaomiKeyError('RSA public key contains trailing DER data')
        modulus = int(key['modulus'])
        exponent = int(key['publicExponent'])
    except XiaomiKeyError:
        raise
    except Exception as exc:
        raise XiaomiKeyError('Invalid PKCS#1 RSA public key') from exc

    if modulus <= 0:
        raise XiaomiKeyError('RSA modulus must be positive')
    if exponent != RSA_PUBLIC_EXPONENT:
        raise XiaomiKeyError(
            f'RSA public exponent must be {RSA_PUBLIC_EXPONENT}'
        )
    if modulus.bit_length() != RSA2048_MODULUS_SIZE * 8:
        raise XiaomiKeyError('PEM key must use an exact 2048-bit RSA modulus')

    return _validate_modulus(
        modulus.to_bytes(RSA2048_MODULUS_SIZE, byteorder='big')
    )


def _decode_subject_public_key_info(der: bytes) -> bytes:
    try:
        info, trailing = der_decode(der, asn1Spec=_SubjectPublicKeyInfo())
        if trailing:
            raise XiaomiKeyError('Public key contains trailing DER data')

        algorithm = str(info['algorithm']['algorithm'])
        if algorithm != _RSA_ENCRYPTION_OID:
            raise XiaomiKeyError('PEM public key is not an RSA key')

        parameters = info['algorithm']['parameters']
        if parameters.isValue and parameters.asOctets() != b'\x05\x00':
            raise XiaomiKeyError(
                'RSA public key has invalid algorithm parameters'
            )

        public_key = info['subjectPublicKey']
        if len(public_key) % 8 != 0:
            raise XiaomiKeyError(
                'RSA public key BIT STRING is not byte-aligned'
            )
        rsa_der = public_key.asOctets()
    except XiaomiKeyError:
        raise
    except Exception as exc:
        raise XiaomiKeyError('Invalid SubjectPublicKeyInfo public key') from exc

    return _decode_rsa_public_key(rsa_der)


def _decode_pem(data: bytes) -> bytes:
    try:
        text = data.decode('ascii').strip()
    except UnicodeDecodeError as exc:
        raise XiaomiKeyError('PEM public key must contain ASCII text') from exc

    if 'PRIVATE KEY' in text:
        raise XiaomiKeyError('Private keys are not accepted')

    match = _PEM_RE.fullmatch(text)
    if match is None:
        raise XiaomiKeyError('Malformed PEM public key')

    label, encoded = match.groups()
    if label not in {'PUBLIC KEY', 'RSA PUBLIC KEY'}:
        raise XiaomiKeyError(f'Unsupported PEM public key label: {label}')

    try:
        der = base64.b64decode(''.join(encoded.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise XiaomiKeyError('Malformed PEM base64 data') from exc

    if label == 'PUBLIC KEY':
        return _decode_subject_public_key_info(der)
    return _decode_rsa_public_key(der)


def normalize_rsa_modulus(data: bytes) -> bytes:
    """
    Normalize an RSA-2048 public key input to a big-endian modulus.

    Supported formats are an RSA public-key PEM, a raw 256-byte modulus, or
    exactly 512 hexadecimal characters (ASCII whitespace is ignored). PEM
    inputs must use exponent 65537; raw and hexadecimal inputs contain no
    exponent. Private-key PEM containers are rejected without decoding them.

    Args:
        data: Public key or modulus bytes

    Returns:
        The validated 256-byte big-endian RSA modulus

    Raises:
        XiaomiKeyError: If the input is unsupported or invalid
    """
    stripped = data.lstrip()
    if stripped.startswith(b'-----BEGIN '):
        return _decode_pem(data)

    try:
        compact_text = ''.join(data.decode('ascii').split())
    except UnicodeDecodeError:
        compact_text = ''

    if _HEX_MODULUS_RE.fullmatch(compact_text):
        return _validate_modulus(bytes.fromhex(compact_text))

    if len(data) == RSA2048_MODULUS_SIZE:
        return _validate_modulus(bytes(data))

    raise XiaomiKeyError(
        'Expected an RSA public-key PEM, 256-byte raw modulus, or '
        '512-character hexadecimal modulus'
    )


def load_rsa_modulus(path: str | Path) -> bytes:
    """
    Load and normalize an RSA-2048 public key or modulus from a file.

    Args:
        path: File containing a supported public key or modulus format

    Returns:
        The validated 256-byte big-endian RSA modulus
    """
    key_path = Path(path)
    try:
        data = key_path.read_bytes()
    except OSError as exc:
        raise XiaomiKeyError(
            f'Unable to read public key {key_path}: {exc}'
        ) from exc
    return normalize_rsa_modulus(data)


def replace_unique_modulus(
    payload: bytes, stock_modulus: bytes, replacement_modulus: bytes
) -> tuple[bytes, int]:
    """
    Replace one exact stock RSA modulus in an LK payload.

    The operation fails closed unless the stock modulus occurs exactly once
    and the replacement modulus is absent. Both values must be valid,
    equal-length RSA-2048 moduli.

    Args:
        payload: LK partition payload to patch
        stock_modulus: Expected embedded stock modulus
        replacement_modulus: New public modulus

    Returns:
        A tuple containing the patched payload and replacement byte offset

    Raises:
        XiaomiKeyError: If validation or uniqueness checks fail
    """
    stock = _validate_modulus(bytes(stock_modulus))
    replacement = _validate_modulus(bytes(replacement_modulus))

    if stock == replacement:
        raise XiaomiKeyError('Stock and replacement RSA moduli are identical')

    offset = payload.find(stock)
    if offset < 0:
        raise XiaomiKeyError(
            'Stock RSA modulus must occur exactly once in the LK payload; '
            'found 0'
        )
    if payload.find(stock, offset + 1) >= 0:
        raise XiaomiKeyError(
            'Stock RSA modulus must occur exactly once in the LK payload; '
            'found multiple occurrences'
        )

    if payload.find(replacement) >= 0:
        raise XiaomiKeyError(
            'Replacement RSA modulus is already present in the LK payload'
        )

    patched = (
        payload[:offset]
        + replacement
        + payload[offset + RSA2048_MODULUS_SIZE :]
    )

    if len(patched) != len(payload):
        raise XiaomiKeyError('Internal error: modulus replacement changed size')
    if patched.find(stock) >= 0:
        raise XiaomiKeyError(
            'Internal error: stock modulus remains after patch'
        )
    first_replacement = patched.find(replacement)
    if first_replacement != offset:
        raise XiaomiKeyError('Internal error: replacement verification failed')
    if patched.find(replacement, first_replacement + 1) >= 0:
        raise XiaomiKeyError(
            'Internal error: modulus replacement verification failed'
        )

    return patched, offset
