"""
SPDX-FileCopyrightText: 2026 lokey0905
SPDX-License-Identifier: GPL-3.0-or-later

Unit tests for the semantic OPPO fastboot-gate locator.
"""

from __future__ import annotations

import struct
import unittest
from dataclasses import replace

from lkpatcher.oppo import (
    AARCH64_NOP,
    FAILURE_ANCHOR,
    SUCCESS_ANCHORS,
    THUMB_NOP,
    OppoFastbootError,
    locate_oppo_fastboot_gate,
    patch_oppo_fastboot_gate,
    verify_oppo_fastboot_payload,
)


def _encode_thumb_bl(address: int, target: int) -> bytes:
    immediate = target - (address + 4)
    if immediate & 1 or not -(1 << 24) <= immediate < (1 << 24):
        raise ValueError('Thumb BL target is out of range')
    encoded = immediate & ((1 << 25) - 1)
    sign = (encoded >> 24) & 1
    i1 = (encoded >> 23) & 1
    i2 = (encoded >> 22) & 1
    j1 = (~(i1 ^ sign)) & 1
    j2 = (~(i2 ^ sign)) & 1
    first = 0xF000 | (sign << 10) | ((encoded >> 12) & 0x03FF)
    second = 0xD000 | (j1 << 13) | (j2 << 11)
    second |= (encoded >> 1) & 0x07FF
    return struct.pack('<HH', first, second)


def _write_thumb_pic_ref(
    data: bytearray,
    base: int,
    load_offset: int,
    pool_offset: int,
    target_offset: int,
) -> None:
    load_pc = (base + load_offset + 4) & ~3
    displacement = base + pool_offset - load_pc
    if displacement < 0 or displacement % 4 or displacement > 1020:
        raise ValueError('Thumb literal pool is out of range')
    load_word = 0x4800 | (displacement // 4)
    struct.pack_into('<H', data, load_offset, load_word)
    struct.pack_into('<H', data, load_offset + 2, 0x4478)
    # 0x4478 is ADD (register) T2, whose PC operand is address + 4 without
    # the word alignment used by literal loads and ADR.
    add_pc = base + load_offset + 2 + 4
    relative = base + target_offset - add_pc
    struct.pack_into('<i', data, pool_offset, relative)


def _thumb_fixture(extra_caller: bool = False) -> tuple[bytes, int]:
    base = 0x10000000
    data = bytearray(0x500)
    function = 0x100
    caller = 0x40
    success = 0x300
    failure = 0x340

    data[function : function + 2] = bytes.fromhex('08 b5')
    _write_thumb_pic_ref(data, base, 0x102, 0x180, success)
    data[0x106:0x108] = bytes.fromhex('00 bf')
    _write_thumb_pic_ref(data, base, 0x108, 0x184, failure)
    data[0x10C:0x10E] = bytes.fromhex('08 bd')
    data[caller : caller + 4] = _encode_thumb_bl(base + caller, base + function)
    if extra_caller:
        data[0x60:0x64] = _encode_thumb_bl(base + 0x60, base + function)

    data[success : success + len(SUCCESS_ANCHORS[0]) + 3] = (
        SUCCESS_ANCHORS[0] + b'\n\n\x00'
    )
    data[failure : failure + len(FAILURE_ANCHOR) + 3] = (
        FAILURE_ANCHOR + b'\n\n\x00'
    )
    return bytes(data), base


def _encode_adrp(address: int, target: int, register: int) -> bytes:
    page_delta = (target & ~0xFFF) - (address & ~0xFFF)
    immediate = page_delta >> 12
    encoded = immediate & ((1 << 21) - 1)
    word = 0x90000000
    word |= (encoded & 3) << 29
    word |= ((encoded >> 2) & 0x7FFFF) << 5
    word |= register
    return struct.pack('<I', word)


def _encode_add_immediate(
    destination: int, source: int, immediate: int
) -> bytes:
    word = 0x91000000
    word |= (immediate & 0xFFF) << 10
    word |= (source & 0x1F) << 5
    word |= destination & 0x1F
    return struct.pack('<I', word)


def _encode_aarch64_bl(address: int, target: int) -> bytes:
    immediate = target - address
    if immediate % 4:
        raise ValueError('AArch64 BL target is unaligned')
    word = 0x94000000 | ((immediate >> 2) & 0x03FFFFFF)
    return struct.pack('<I', word)


def _aarch64_fixture(
    standard_prologue: bool = False,
    mismatched_register: bool = False,
) -> tuple[bytes, int]:
    base = 0x400000
    data = bytearray(0x1000)
    function = 0x100
    caller = 0x40
    success = 0x800
    failure = 0x840

    data[function : function + 4] = (
        bytes.fromhex('fd 7b bf a9')
        if standard_prologue
        else bytes.fromhex('3f 23 03 d5')
    )
    data[0x104:0x108] = _encode_adrp(base + 0x104, base + success, 0)
    source = 1 if mismatched_register else 0
    data[0x108:0x10C] = _encode_add_immediate(0, source, success)
    data[0x10C:0x110] = _encode_adrp(base + 0x10C, base + failure, 1)
    data[0x110:0x114] = _encode_add_immediate(1, 1, failure)
    data[caller : caller + 4] = _encode_aarch64_bl(
        base + caller, base + function
    )
    data[success : success + len(SUCCESS_ANCHORS[0]) + 1] = (
        SUCCESS_ANCHORS[0] + b'\x00'
    )
    data[failure : failure + len(FAILURE_ANCHOR) + 1] = FAILURE_ANCHOR + b'\x00'
    return bytes(data), base


class OppoThumbLocatorTests(unittest.TestCase):
    def test_locates_and_patches_unique_thumb_callsite(self) -> None:
        payload, base = _thumb_fixture()
        location = locate_oppo_fastboot_gate(payload, base)

        self.assertEqual(location.architecture, 'thumb')
        self.assertEqual(location.method, 'semantic-callsite')
        self.assertEqual(location.patch_offset, 0x40)
        self.assertEqual(location.function_va, base + 0x100)
        self.assertEqual(location.replacement, THUMB_NOP)

        patched = patch_oppo_fastboot_gate(payload, location)
        self.assertEqual(patched[0x40:0x44], THUMB_NOP)
        verify_oppo_fastboot_payload(payload, patched, location)

    def test_exact_offset_patch_ignores_duplicate_unaligned_bytes(self) -> None:
        payload, base = _thumb_fixture()
        duplicate = payload[0x40:0x44]
        mutable = bytearray(payload)
        mutable[0x51:0x55] = duplicate
        payload = bytes(mutable)

        location = locate_oppo_fastboot_gate(payload, base)
        patched = patch_oppo_fastboot_gate(payload, location)
        self.assertEqual(patched[0x40:0x44], THUMB_NOP)
        self.assertEqual(patched[0x51:0x55], duplicate)

    def test_rejects_multiple_thumb_callers(self) -> None:
        payload, base = _thumb_fixture(extra_caller=True)
        with self.assertRaises(OppoFastbootError):
            locate_oppo_fastboot_gate(payload, base)

    def test_rejects_missing_failure_anchor(self) -> None:
        payload, base = _thumb_fixture()
        payload = payload.replace(FAILURE_ANCHOR, b'x' * len(FAILURE_ANCHOR))
        with self.assertRaises(OppoFastbootError):
            locate_oppo_fastboot_gate(payload, base)

    def test_rejects_changed_preimage(self) -> None:
        payload, base = _thumb_fixture()
        location = locate_oppo_fastboot_gate(payload, base)
        mutable = bytearray(payload)
        mutable[location.patch_offset] ^= 1
        with self.assertRaisesRegex(OppoFastbootError, 'preimage'):
            patch_oppo_fastboot_gate(bytes(mutable), location)

    def test_rejects_inconsistent_location_va(self) -> None:
        payload, base = _thumb_fixture()
        location = locate_oppo_fastboot_gate(payload, base)
        location = replace(location, patch_va=location.patch_va + 2)
        with self.assertRaisesRegex(OppoFastbootError, 'VA'):
            patch_oppo_fastboot_gate(payload, location)


class OppoAarch64LocatorTests(unittest.TestCase):
    def test_locates_paciasp_aarch64_callsite(self) -> None:
        payload, base = _aarch64_fixture()
        location = locate_oppo_fastboot_gate(payload, base)

        self.assertEqual(location.architecture, 'aarch64')
        self.assertEqual(location.patch_offset, 0x40)
        self.assertEqual(location.replacement, AARCH64_NOP)
        patched = patch_oppo_fastboot_gate(payload, location)
        self.assertEqual(patched[0x40:0x44], AARCH64_NOP)

    def test_accepts_standard_frame_pointer_prologue(self) -> None:
        payload, base = _aarch64_fixture(standard_prologue=True)
        location = locate_oppo_fastboot_gate(payload, base)
        self.assertEqual(location.function_va, base + 0x100)

    def test_rejects_mismatched_adrp_add_registers(self) -> None:
        payload, base = _aarch64_fixture(mismatched_register=True)
        with self.assertRaises(OppoFastbootError):
            locate_oppo_fastboot_gate(payload, base)


class OppoNoPatternFallbackTests(unittest.TestCase):
    def test_rejects_legacy_signature_without_anchors(self) -> None:
        payload = bytearray(0x300)
        signature = bytes.fromhex('f0 b5 ad f5 92 5d')
        payload[0x100 : 0x100 + len(signature)] = signature
        with self.assertRaisesRegex(OppoFastbootError, 'pattern-only'):
            locate_oppo_fastboot_gate(bytes(payload), 0x48000000)

    def test_semantic_ambiguity_does_not_use_pattern_fallback(self) -> None:
        payload, base = _thumb_fixture(extra_caller=True)
        mutable = bytearray(payload)
        signature = bytes.fromhex('f0 b5 ad f5 92 5d')
        mutable[0x200 : 0x200 + len(signature)] = signature
        with self.assertRaisesRegex(OppoFastbootError, 'pattern-only'):
            locate_oppo_fastboot_gate(bytes(mutable), base)


if __name__ == '__main__':
    unittest.main()
