"""
SPDX-FileCopyrightText: 2026 lokey0905
SPDX-License-Identifier: GPL-3.0-or-later
"""

from __future__ import annotations

import logging
import unittest
from unittest.mock import Mock

from lkpatcher.patcher import _merge_cert_bypass_contents


class CertBypassPaddingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = Mock(spec=logging.Logger)

    def test_consumes_enough_zero_padding(self) -> None:
        region_end = 100
        rebuilt = b'A' * (region_end + 96)
        trailing = b'\x00' * 256

        merged = _merge_cert_bypass_contents(
            rebuilt, region_end, trailing, self.logger
        )

        self.assertEqual(len(merged), region_end + len(trailing))
        self.assertEqual(merged, rebuilt + trailing[96:])
        self.logger.warning.assert_not_called()

    def test_consumes_enough_ff_padding(self) -> None:
        region_end = 64
        rebuilt = b'B' * (region_end + 32)
        trailing = b'\xff' * 128

        merged = _merge_cert_bypass_contents(
            rebuilt, region_end, trailing, self.logger
        )

        self.assertEqual(len(merged), region_end + len(trailing))
        self.assertEqual(merged, rebuilt + trailing[32:])
        self.logger.warning.assert_not_called()

    def test_preserves_insufficient_padding_and_warns(self) -> None:
        region_end = 80
        rebuilt = b'C' * (region_end + 96)
        trailing = b'\x00' * 32

        merged = _merge_cert_bypass_contents(
            rebuilt, region_end, trailing, self.logger
        )

        self.assertEqual(merged, rebuilt + trailing)
        self.logger.warning.assert_called_once()

    def test_preserves_nonuniform_trailing_data_and_warns(self) -> None:
        region_end = 80
        rebuilt = b'D' * (region_end + 16)
        trailing = b'\x00\xff' * 64

        merged = _merge_cert_bypass_contents(
            rebuilt, region_end, trailing, self.logger
        )

        self.assertEqual(merged, rebuilt + trailing)
        self.logger.warning.assert_called_once()

    def test_preserves_trailing_data_when_region_does_not_grow(self) -> None:
        region_end = 40
        rebuilt = b'E' * region_end
        trailing = b'not-padding'

        merged = _merge_cert_bypass_contents(
            rebuilt, region_end, trailing, self.logger
        )

        self.assertEqual(merged, rebuilt + trailing)
        self.logger.warning.assert_not_called()


if __name__ == '__main__':
    unittest.main()
