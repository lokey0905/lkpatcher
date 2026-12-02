"""
SPDX-FileCopyrightText: 2026 lokey0905
SPDX-License-Identifier: GPL-3.0-or-later

Integration tests for the OPPO command-line workflow.
"""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from lkpatcher.main import main
from lkpatcher.oppo import OppoFastbootLocation


def _location() -> OppoFastbootLocation:
    return OppoFastbootLocation(
        architecture='thumb',
        method='semantic-callsite',
        base_va=0x48000000,
        patch_offset=4,
        patch_va=0x48000004,
        function_va=0x48000100,
        original=b'call',
        replacement=b'nops',
        anchors=('fastboot_unlock_verify ok',),
        xrefs=(0x48000110,),
        callers=(0x48000004,),
    )


class _Partition:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.lk_address = 0x48000000


class _Image:
    def __init__(self, data: bytes, events: list[str]) -> None:
        self.partitions = {'lk': _Partition(data)}
        self.contents = b'original-container'
        self.events = events

    def save(self, _path: Path) -> None:
        self.events.append('save')


class _Patcher:
    def __init__(self, signed: list[str] | None = None) -> None:
        self.events: list[str] = []
        self.image = _Image(b'original', self.events)
        self.signed = ['lk'] if signed is None else signed

    def replace_partition(self, name: str, data: bytes) -> None:
        self.image.partitions[name].data = data
        self.events.append('replace')

    def apply_cert_bypass(self, _mode: object) -> list[str]:
        if self.image.partitions['lk'].data != b'patched':
            raise AssertionError('cert bypass ran before OPPO patch')
        self.events.append('cert-bypass')
        return self.signed


class OppoCliTests(unittest.TestCase):
    def test_enable_requires_cert_bypass(self) -> None:
        argv = ['lkpatcher', 'lk.img', '--oppo-enable-fastboot']
        with (
            patch('sys.argv', argv),
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(SystemExit, '2'),
        ):
            main()

    def test_analyze_is_read_only(self) -> None:
        fake_patcher = _Patcher()
        argv = ['lkpatcher', 'lk.img', '--oppo-analyze-fastboot']
        with (
            patch('sys.argv', argv),
            patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
            patch(
                'lkpatcher.main.locate_oppo_fastboot',
                return_value=(_location(), b'original'),
            ),
        ):
            result = main()
        self.assertEqual(result, 0)
        self.assertEqual(fake_patcher.events, [])

    def test_enable_patches_then_resigns_saves_and_verifies(self) -> None:
        fake_patcher = _Patcher()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'oppo-fastboot.img'
            argv = [
                'lkpatcher',
                'lk.img',
                '--oppo-enable-fastboot',
                '--cert-bypass',
                'override',
                '-o',
                str(output),
            ]

            def verify(*_args: object) -> None:
                fake_patcher.events.append('verify')

            with (
                patch('sys.argv', argv),
                patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
                patch(
                    'lkpatcher.main.locate_oppo_fastboot',
                    return_value=(_location(), b'original'),
                ),
                patch(
                    'lkpatcher.main.patch_oppo_fastboot_gate',
                    return_value=b'patched',
                ),
                patch('lkpatcher.main.preserve_oppo_trailing_data'),
                patch(
                    'lkpatcher.main.verify_oppo_fastboot_output',
                    side_effect=verify,
                ),
            ):
                result = main()

        self.assertEqual(result, 0)
        self.assertEqual(
            fake_patcher.events,
            ['replace', 'cert-bypass', 'save', 'verify'],
        )

    def test_dry_run_does_not_replace_resign_or_save(self) -> None:
        fake_patcher = _Patcher()
        argv = [
            'lkpatcher',
            'lk.img',
            '--oppo-enable-fastboot',
            '--cert-bypass',
            '--dry-run',
        ]
        with (
            patch('sys.argv', argv),
            patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
            patch(
                'lkpatcher.main.locate_oppo_fastboot',
                return_value=(_location(), b'original'),
            ),
            patch('lkpatcher.main.patch_oppo_fastboot_gate') as patch_gate,
        ):
            result = main()

        self.assertEqual(result, 0)
        self.assertEqual(fake_patcher.events, [])
        patch_gate.assert_not_called()

    def test_rejects_generic_patch_selection(self) -> None:
        argv = [
            'lkpatcher',
            'lk.img',
            '--oppo-enable-fastboot',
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

    def test_rejects_other_early_return_operation(self) -> None:
        argv = [
            'lkpatcher',
            'lk.img',
            '--oppo-enable-fastboot',
            '--cert-bypass',
            '--list-partitions',
        ]
        with (
            patch('sys.argv', argv),
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(SystemExit, '2'),
        ):
            main()

    def test_rejects_input_as_output(self) -> None:
        fake_patcher = _Patcher()
        argv = [
            'lkpatcher',
            'lk.img',
            '--oppo-enable-fastboot',
            '--cert-bypass',
            '-o',
            'lk.img',
        ]
        with (
            patch('sys.argv', argv),
            patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
            patch(
                'lkpatcher.main.locate_oppo_fastboot',
                return_value=(_location(), b'original'),
            ),
            patch(
                'lkpatcher.main.patch_oppo_fastboot_gate',
                return_value=b'patched',
            ),
            patch('lkpatcher.main.preserve_oppo_trailing_data'),
        ):
            result = main()

        self.assertEqual(result, 1)
        self.assertEqual(fake_patcher.events, ['replace'])

    def test_verification_failure_leaves_no_output(self) -> None:
        fake_patcher = _Patcher()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'oppo-fastboot.img'
            argv = [
                'lkpatcher',
                'lk.img',
                '--oppo-enable-fastboot',
                '--cert-bypass',
                '-o',
                str(output),
            ]
            with (
                patch('sys.argv', argv),
                patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
                patch(
                    'lkpatcher.main.locate_oppo_fastboot',
                    return_value=(_location(), b'original'),
                ),
                patch(
                    'lkpatcher.main.patch_oppo_fastboot_gate',
                    return_value=b'patched',
                ),
                patch('lkpatcher.main.preserve_oppo_trailing_data'),
                patch(
                    'lkpatcher.main.verify_oppo_fastboot_output',
                    side_effect=RuntimeError('verification failed'),
                ),
            ):
                result = main()

            self.assertEqual(result, 1)
            self.assertFalse(output.exists())
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_requires_cert_bypass_to_rebuild_lk(self) -> None:
        fake_patcher = _Patcher(signed=[])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'oppo-fastboot.img'
            argv = [
                'lkpatcher',
                'lk.img',
                '--oppo-enable-fastboot',
                '--cert-bypass',
                '-o',
                str(output),
            ]
            with (
                patch('sys.argv', argv),
                patch('lkpatcher.main.LkPatcher', return_value=fake_patcher),
                patch(
                    'lkpatcher.main.locate_oppo_fastboot',
                    return_value=(_location(), b'original'),
                ),
                patch(
                    'lkpatcher.main.patch_oppo_fastboot_gate',
                    return_value=b'patched',
                ),
                patch('lkpatcher.main.preserve_oppo_trailing_data'),
            ):
                result = main()

        self.assertEqual(result, 1)
        self.assertEqual(fake_patcher.events, ['replace', 'cert-bypass'])


if __name__ == '__main__':
    unittest.main()
