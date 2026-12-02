"""
SPDX-FileCopyrightText: 2026 lokey0905
SPDX-License-Identifier: GPL-3.0-or-later

Integration tests for the Xiaomi command-line wiring.
"""

from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from lkpatcher.main import main, replace_xiaomi_unlock_key
from lkpatcher.xiaomi import (
    RSA2048_MODULUS_SIZE,
    STOCK_XIAOMI_UNLOCK_MODULUS,
    XiaomiKeyError,
)


def _replacement_modulus() -> bytes:
    modulus = bytearray(RSA2048_MODULUS_SIZE)
    modulus[0] = 0xD1
    for index in range(1, RSA2048_MODULUS_SIZE - 1):
        modulus[index] = (index * 29 + 17) & 0xFF
    modulus[-1] = 0xD3
    return bytes(modulus)


class _Partition:
    def __init__(self, data: bytes) -> None:
        self.data = data


class _Image:
    def __init__(self, data: bytes | None = None) -> None:
        self.partitions = {} if data is None else {'lk': _Partition(data)}


class _Patcher:
    def __init__(self, data: bytes | None = None) -> None:
        self.image = _Image(data)
        self.replaced = False

    def replace_partition(self, name: str, data: bytes) -> None:
        self.image.partitions[name].data = data
        self.replaced = True


class _WorkflowImage(_Image):
    def __init__(self, data: bytes, events: list[str]) -> None:
        super().__init__(data)
        self.events = events

    def save(self, _path: Path) -> None:
        self.events.append('save')


class _WorkflowPatcher(_Patcher):
    def __init__(self, data: bytes, replacement: bytes) -> None:
        self.events: list[str] = []
        self.image = _WorkflowImage(data, self.events)
        self.replacement = replacement
        self.replaced = False

    def replace_partition(self, name: str, data: bytes) -> None:
        super().replace_partition(name, data)
        self.events.append('replace')

    def apply_cert_bypass(self, _mode: object) -> list[str]:
        self.assert_replacement_applied()
        self.events.append('cert-bypass')
        return ['lk']

    def assert_replacement_applied(self) -> None:
        data = self.image.partitions['lk'].data
        if self.replacement not in data:
            raise AssertionError('cert bypass ran before key replacement')


class XiaomiCliTests(unittest.TestCase):
    def test_helper_replaces_lk_and_reports_fingerprint(self) -> None:
        replacement = _replacement_modulus()
        payload = b'prefix' + STOCK_XIAOMI_UNLOCK_MODULUS + b'suffix'
        patcher = _Patcher(payload)

        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / 'public-modulus.bin'
            key_path.write_bytes(replacement)
            offset, fingerprint = replace_xiaomi_unlock_key(  # type: ignore[arg-type]
                patcher, key_path
            )

        self.assertTrue(patcher.replaced)
        self.assertEqual(offset, len(b'prefix'))
        self.assertEqual(
            patcher.image.partitions['lk'].data,
            b'prefix' + replacement + b'suffix',
        )
        self.assertEqual(fingerprint, hashlib.sha256(replacement).hexdigest())

    def test_helper_requires_lk_partition(self) -> None:
        patcher = _Patcher()
        with self.assertRaisesRegex(XiaomiKeyError, "'lk' partition"):
            replace_xiaomi_unlock_key(  # type: ignore[arg-type]
                patcher, Path('unused')
            )

    def test_cli_requires_cert_bypass(self) -> None:
        argv = [
            'lkpatcher',
            'lk.img',
            '--xiaomi-unlock-key',
            'public.pem',
        ]
        with (
            patch('sys.argv', argv),
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(SystemExit, '2'),
        ):
            main()

    def test_cli_replaces_then_resigns_then_saves(self) -> None:
        replacement = _replacement_modulus()
        payload = b'prefix' + STOCK_XIAOMI_UNLOCK_MODULUS + b'suffix'
        fake_patcher = _WorkflowPatcher(payload, replacement)

        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / 'public-modulus.bin'
            output_path = Path(directory) / 'lk-xiaomi-key.img'
            key_path.write_bytes(replacement)
            argv = [
                'lkpatcher',
                'lk.img',
                '--xiaomi-unlock-key',
                str(key_path),
                '--cert-bypass',
                'override',
                '-o',
                str(output_path),
            ]
            with (
                patch('sys.argv', argv),
                patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
            ):
                result = main()

        self.assertEqual(result, 0)
        self.assertEqual(
            fake_patcher.events, ['replace', 'cert-bypass', 'save']
        )

    def test_cli_rejects_generic_patch_selection(self) -> None:
        argv = [
            'lkpatcher',
            'lk.img',
            '--xiaomi-unlock-key',
            'public.pem',
            '--cert-bypass',
            '--category',
            'fastboot',
        ]
        with (
            patch('sys.argv', argv),
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(SystemExit, '2'),
        ):
            main()


if __name__ == '__main__':
    unittest.main()
