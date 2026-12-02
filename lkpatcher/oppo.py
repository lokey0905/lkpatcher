"""Semantic OPPO/OPLUS fastboot-gate location and patching.

The dedicated operation in this module is intentionally narrower than the
legacy ``fastboot`` patch category.  It resolves the
``fastboot_unlock_verify`` debug strings back to their enclosing function,
requires a single direct caller, and patches that exact call site.
"""

from __future__ import annotations

import struct
from copy import copy
from dataclasses import asdict, dataclass
from typing import Any

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_THUMB,
    Cs,
)
from capstone.arm import (
    ARM_OP_MEM,
    ARM_OP_REG,
    ARM_REG_LR,
    ARM_REG_PC,
    ARM_REG_SP,
)
from capstone.arm64 import (
    ARM64_OP_IMM,
    ARM64_OP_MEM,
    ARM64_OP_REG,
    ARM64_REG_SP,
    ARM64_REG_X29,
    ARM64_REG_X30,
)
from liblk.image import LkImage

from lkpatcher.cert_bypass import (
    CertBypassMode,
    build_bypass_cert2_override,
    build_bypass_cert2_wrap,
)
from lkpatcher.exceptions import LkPatcherError

SUCCESS_ANCHORS = (
    b'fastboot_unlock_verify ok',
    b'fastboot_unlock_verify pass',
)
FAILURE_ANCHOR = b'fastboot_unlock_verify fail'

THUMB_NOP = bytes.fromhex('00 bf 00 bf')
AARCH64_NOP = bytes.fromhex('1f 20 03 d5')

_U64_MASK = (1 << 64) - 1


class OppoFastbootError(LkPatcherError):
    """Raised when the OPPO fastboot gate cannot be patched unambiguously."""


@dataclass(frozen=True)
class OppoFastbootLocation:
    """A fail-closed OPPO fastboot patch decision."""

    architecture: str
    method: str
    base_va: int
    patch_offset: int
    patch_va: int
    function_va: int
    original: bytes
    replacement: bytes
    anchors: tuple[str, ...]
    xrefs: tuple[int, ...]
    callers: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly diagnostic report."""
        result = asdict(self)
        result['base_va'] = hex(self.base_va)
        result['patch_offset'] = hex(self.patch_offset)
        result['patch_va'] = hex(self.patch_va)
        result['function_va'] = hex(self.function_va)
        result['original'] = self.original.hex(' ')
        result['replacement'] = self.replacement.hex(' ')
        result['xrefs'] = [hex(value) for value in self.xrefs]
        result['callers'] = [hex(value) for value in self.callers]
        return result


def _find_all(data: bytes, needle: bytes) -> list[int]:
    offsets: list[int] = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            return offsets
        offsets.append(offset)
        start = offset + 1


def _validated_anchor_offsets(data: bytes, anchor: bytes) -> list[int]:
    offsets = _find_all(data, anchor)
    validated: list[int] = []
    for offset in offsets:
        suffix = data[offset + len(anchor) : offset + len(anchor) + 9]
        terminator = suffix.find(b'\x00')
        if terminator >= 0 and not suffix[:terminator].strip(b'\r\n'):
            validated.append(offset)
    return validated


def _anchor_map(data: bytes) -> dict[int, bytes]:
    result: dict[int, bytes] = {}
    for anchor in (*SUCCESS_ANCHORS, FAILURE_ANCHOR):
        for offset in _validated_anchor_offsets(data, anchor):
            result[offset] = anchor
    return result


def _is_thumb_prologue(data: bytes, base: int, offset: int) -> bool:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    insns = list(md.disasm(data[offset : offset + 4], base + offset, count=1))
    if not insns:
        return False
    insn = insns[0]
    if insn.mnemonic in {'push', 'push.w'}:
        return any(
            operand.type == ARM_OP_REG and operand.reg == ARM_REG_LR
            for operand in insn.operands
        )
    if insn.mnemonic == 'stmdb' and insn.operands:
        first = insn.operands[0]
        return (
            first.type == ARM_OP_REG
            and first.reg == ARM_REG_SP
            and any(
                operand.type == ARM_OP_REG and operand.reg == ARM_REG_LR
                for operand in insn.operands[1:]
            )
        )
    return False


def _thumb_range_decodes(data: bytes, base: int, start: int, end: int) -> bool:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    position = start
    while position < end:
        insns = list(
            md.disasm(data[position : position + 4], base + position, count=1)
        )
        if not insns or insns[0].size not in (2, 4):
            return False
        position += insns[0].size
    return position == end


def _find_thumb_prologue(
    data: bytes,
    base: int,
    xref_offset: int,
    max_back: int = 0x1000,
) -> int | None:
    lower = max(0, xref_offset - max_back)
    for offset in range(xref_offset & ~1, lower - 1, -2):
        if _is_thumb_prologue(data, base, offset) and _thumb_range_decodes(
            data, base, offset, xref_offset
        ):
            return offset
    return None


def _thumb_pic_xrefs(
    data: bytes,
    base: int,
    targets: set[int],
) -> dict[int, list[int]]:
    """Resolve Thumb ``LDR literal`` plus ``ADD reg, PC`` string refs."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    result: dict[int, list[int]] = {target: [] for target in targets}

    for offset in range(0, len(data) - 4, 2):
        insns = list(
            md.disasm(data[offset : offset + 4], base + offset, count=1)
        )
        if not insns:
            continue
        load = insns[0]
        if load.mnemonic not in {'ldr', 'ldr.w'} or len(load.operands) < 2:
            continue
        dst, source = load.operands[0], load.operands[1]
        if (
            dst.type != ARM_OP_REG
            or source.type != ARM_OP_MEM
            or source.mem.base != ARM_REG_PC
        ):
            continue

        pc = (load.address + 4) & ~3
        pool_va = pc + source.mem.disp
        pool_offset = pool_va - base
        if pool_offset < 0 or pool_offset + 4 > len(data):
            continue
        relative = struct.unpack_from('<i', data, pool_offset)[0]

        follow_offset = offset + load.size
        follow = list(
            md.disasm(
                data[follow_offset : follow_offset + 16],
                base + follow_offset,
                count=5,
            )
        )
        for add in follow:
            if add.address - load.address > 12:
                break
            if add.mnemonic not in {'add', 'add.w'}:
                continue
            operands = add.operands
            if not operands or operands[0].type != ARM_OP_REG:
                continue
            if operands[0].reg != dst.reg:
                continue
            registers = [
                operand.reg
                for operand in operands[1:]
                if operand.type == ARM_OP_REG
            ]
            if ARM_REG_PC not in registers:
                continue
            if len(operands) >= 3 and dst.reg not in registers:
                continue

            # This is the 16-bit ADD (register) T2 form. Reading R[PC]
            # yields the instruction address plus 4; unlike a literal load
            # or ADR, this value is not word-aligned first.
            target = add.address + 4 + relative
            if target in targets:
                result[target].append(load.address)
            break
    return result


def _decode_thumb_bl(data: bytes, base: int, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(data) or offset & 1:
        return None
    first, second = struct.unpack_from('<HH', data, offset)
    if first & 0xF800 != 0xF000 or second & 0xD000 != 0xD000:
        return None

    sign = (first >> 10) & 1
    j1 = (second >> 13) & 1
    j2 = (second >> 11) & 1
    i1 = (~(j1 ^ sign)) & 1
    i2 = (~(j2 ^ sign)) & 1
    immediate = (
        (sign << 24)
        | (i1 << 23)
        | (i2 << 22)
        | ((first & 0x03FF) << 12)
        | ((second & 0x07FF) << 1)
    )
    if immediate & (1 << 24):
        immediate -= 1 << 25
    return base + offset + 4 + immediate


def _thumb_bl_callers(data: bytes, base: int, target: int) -> list[int]:
    return [
        base + offset
        for offset in range(0, len(data) - 3, 2)
        if _decode_thumb_bl(data, base, offset) == target
    ]


def _locate_thumb(data: bytes, base: int) -> OppoFastbootLocation:
    anchors = _anchor_map(data)
    success = {
        base + offset
        for offset, anchor in anchors.items()
        if anchor in SUCCESS_ANCHORS
    }
    failure = {
        base + offset
        for offset, anchor in anchors.items()
        if anchor == FAILURE_ANCHOR
    }
    if not success or not failure:
        raise OppoFastbootError(
            'Thumb semantic scan requires NUL-terminated OPPO verify '
            'success and failure strings'
        )

    targets = success | failure
    xrefs = _thumb_pic_xrefs(data, base, targets)
    candidates: dict[int, set[int]] = {}
    candidate_kinds: dict[int, set[str]] = {}
    for target, references in xrefs.items():
        for reference in references:
            function = _find_thumb_prologue(data, base, reference - base)
            if function is None:
                continue
            function_va = base + function
            candidates.setdefault(function_va, set()).add(reference)
            kind = 'success' if target in success else 'failure'
            candidate_kinds.setdefault(function_va, set()).add(kind)

    valid: list[tuple[int, list[int], set[int]]] = []
    for function_va, reference_set in candidates.items():
        if candidate_kinds.get(function_va) != {'success', 'failure'}:
            continue
        callers = _thumb_bl_callers(data, base, function_va)
        if len(callers) == 1:
            valid.append((function_va, callers, reference_set))

    if len(valid) != 1:
        raise OppoFastbootError(
            'Thumb fastboot verifier did not resolve to exactly one '
            f'function with one direct caller (found {len(valid)})'
        )

    function_va, callers, reference_set = valid[0]
    patch_va = callers[0]
    patch_offset = patch_va - base
    original = data[patch_offset : patch_offset + 4]
    if _decode_thumb_bl(data, base, patch_offset) != function_va:
        raise OppoFastbootError('Thumb call site failed final BL validation')

    used_anchors = tuple(
        sorted(
            anchor.decode('ascii')
            for offset, anchor in anchors.items()
            if base + offset in targets and xrefs.get(base + offset)
        )
    )
    return OppoFastbootLocation(
        architecture='thumb',
        method='semantic-callsite',
        base_va=base,
        patch_offset=patch_offset,
        patch_va=patch_va,
        function_va=function_va,
        original=original,
        replacement=THUMB_NOP,
        anchors=used_anchors,
        xrefs=tuple(sorted(reference_set)),
        callers=tuple(callers),
    )


def _aarch64_instructions(data: bytes, base: int) -> list[Any]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return [
        insn for insn in md.disasm(data[: len(data) & ~3], base) if insn.id != 0
    ]


def _aarch64_xrefs(
    data: bytes,
    base: int,
    targets: set[int],
) -> dict[int, list[int]]:
    insns = _aarch64_instructions(data, base)
    result: dict[int, list[int]] = {target: [] for target in targets}
    for index, page_load in enumerate(insns):
        if page_load.mnemonic != 'adrp' or len(page_load.operands) < 2:
            continue
        dst, page_operand = page_load.operands[0], page_load.operands[1]
        if dst.type != ARM64_OP_REG or page_operand.type != ARM64_OP_IMM:
            continue
        page = page_operand.imm & _U64_MASK
        for add in insns[index + 1 : index + 7]:
            if add.address - page_load.address > 24:
                break
            if add.mnemonic != 'add' or len(add.operands) < 3:
                continue
            add_dst, add_src, immediate = add.operands[:3]
            if (
                add_dst.type != ARM64_OP_REG
                or add_src.type != ARM64_OP_REG
                or immediate.type != ARM64_OP_IMM
                or add_dst.reg != dst.reg
                or add_src.reg != dst.reg
                or not 0 <= immediate.imm <= 0xFFF
            ):
                continue
            target = (page + immediate.imm) & _U64_MASK
            if target in targets:
                result[target].append(page_load.address)
            break
    return result


def _is_aarch64_prologue(insn: Any, word: int) -> bool:
    if word == 0xD503233F:  # paciasp
        return True
    if insn.mnemonic != 'stp' or len(insn.operands) < 3:
        return False
    first, second, memory = insn.operands[:3]
    return (
        first.type == ARM64_OP_REG
        and first.reg == ARM64_REG_X29
        and second.type == ARM64_OP_REG
        and second.reg == ARM64_REG_X30
        and memory.type == ARM64_OP_MEM
        and memory.mem.base == ARM64_REG_SP
        and bool(insn.writeback)
    )


def _find_aarch64_prologue(
    data: bytes,
    base: int,
    xref_offset: int,
    max_back: int = 0x1000,
) -> int | None:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    lower = max(0, xref_offset - max_back)
    for offset in range(xref_offset & ~3, lower - 1, -4):
        if offset + 4 > len(data):
            continue
        insns = list(
            md.disasm(data[offset : offset + 4], base + offset, count=1)
        )
        if not insns:
            continue
        word = struct.unpack_from('<I', data, offset)[0]
        if _is_aarch64_prologue(insns[0], word):
            return offset
    return None


def _decode_aarch64_bl(data: bytes, base: int, offset: int) -> int | None:
    if offset < 0 or offset + 4 > len(data) or offset & 3:
        return None
    word = struct.unpack_from('<I', data, offset)[0]
    if word & 0xFC000000 != 0x94000000:
        return None
    immediate = word & 0x03FFFFFF
    if immediate & (1 << 25):
        immediate -= 1 << 26
    return (base + offset + (immediate << 2)) & _U64_MASK


def _aarch64_bl_callers(data: bytes, base: int, target: int) -> list[int]:
    return [
        base + offset
        for offset in range(0, len(data) - 3, 4)
        if _decode_aarch64_bl(data, base, offset) == target
    ]


def _locate_aarch64(data: bytes, base: int) -> OppoFastbootLocation:
    anchors = _anchor_map(data)
    success = {
        (base + offset) & _U64_MASK
        for offset, anchor in anchors.items()
        if anchor in SUCCESS_ANCHORS
    }
    failure = {
        (base + offset) & _U64_MASK
        for offset, anchor in anchors.items()
        if anchor == FAILURE_ANCHOR
    }
    if not success or not failure:
        raise OppoFastbootError(
            'AArch64 semantic scan requires NUL-terminated OPPO verify '
            'success and failure strings'
        )

    targets = success | failure
    xrefs = _aarch64_xrefs(data, base, targets)
    candidates: dict[int, set[int]] = {}
    candidate_kinds: dict[int, set[str]] = {}
    for target, references in xrefs.items():
        for reference in references:
            function = _find_aarch64_prologue(data, base, reference - base)
            if function is None:
                continue
            function_va = (base + function) & _U64_MASK
            candidates.setdefault(function_va, set()).add(reference)
            kind = 'success' if target in success else 'failure'
            candidate_kinds.setdefault(function_va, set()).add(kind)

    valid: list[tuple[int, list[int], set[int]]] = []
    for function_va, reference_set in candidates.items():
        if candidate_kinds.get(function_va) != {'success', 'failure'}:
            continue
        callers = _aarch64_bl_callers(data, base, function_va)
        if len(callers) == 1:
            valid.append((function_va, callers, reference_set))

    if len(valid) != 1:
        raise OppoFastbootError(
            'AArch64 fastboot verifier did not resolve to exactly one '
            f'function with one direct caller (found {len(valid)})'
        )

    function_va, callers, reference_set = valid[0]
    patch_va = callers[0]
    patch_offset = patch_va - base
    original = data[patch_offset : patch_offset + 4]
    if _decode_aarch64_bl(data, base, patch_offset) != function_va:
        raise OppoFastbootError('AArch64 call site failed final BL validation')

    used_anchors = tuple(
        sorted(
            anchor.decode('ascii')
            for offset, anchor in anchors.items()
            if ((base + offset) & _U64_MASK) in targets
            and xrefs.get((base + offset) & _U64_MASK)
        )
    )
    return OppoFastbootLocation(
        architecture='aarch64',
        method='semantic-callsite',
        base_va=base,
        patch_offset=patch_offset,
        patch_va=patch_va,
        function_va=function_va,
        original=original,
        replacement=AARCH64_NOP,
        anchors=used_anchors,
        xrefs=tuple(sorted(reference_set)),
        callers=tuple(callers),
    )


def locate_oppo_fastboot_gate(
    payload: bytes, base: int
) -> OppoFastbootLocation:
    """Locate the OPPO fastboot gate without modifying *payload*.

    Semantic Thumb and AArch64 candidates are tried independently.  A valid
    candidate must be unique across architectures.  Pattern-only fallback is
    intentionally rejected because it cannot prove fastboot-gate semantics.
    """
    if not payload:
        raise OppoFastbootError('LK payload is empty')
    if base < 0:
        raise OppoFastbootError('LK load address is invalid')

    semantic: list[OppoFastbootLocation] = []
    errors: list[str] = []
    for architecture, locator in (
        ('thumb', _locate_thumb),
        ('aarch64', _locate_aarch64),
    ):
        try:
            semantic.append(locator(payload, base))
        except OppoFastbootError as exc:
            errors.append(f'{architecture}: {exc}')

    if len(semantic) == 1:
        return semantic[0]
    if len(semantic) > 1:
        raise OppoFastbootError(
            'OPPO fastboot gate is ambiguous across instruction sets'
        )

    detail = ' | '.join(errors)
    raise OppoFastbootError(
        'OPPO fastboot semantic resolution failed; refusing pattern-only '
        f'fallback: {detail}'
    )


def patch_oppo_fastboot_gate(
    payload: bytes, location: OppoFastbootLocation
) -> bytes:
    """Patch only the exact offset recorded in *location*."""
    offset = location.patch_offset
    original = location.original
    replacement = location.replacement
    if len(original) != len(replacement):
        raise OppoFastbootError('OPPO fastboot patch must preserve size')
    if offset < 0 or offset + len(original) > len(payload):
        raise OppoFastbootError('OPPO fastboot patch offset is out of range')
    if location.patch_va != location.base_va + offset:
        raise OppoFastbootError('OPPO patch VA does not match its offset')
    if payload[offset : offset + len(original)] != original:
        raise OppoFastbootError('OPPO fastboot patch preimage changed')

    if location.method == 'semantic-callsite':
        if location.architecture == 'thumb':
            if replacement != THUMB_NOP:
                raise OppoFastbootError('Unexpected Thumb replacement bytes')
            target = _decode_thumb_bl(payload, location.base_va, offset)
            if target != location.function_va:
                raise OppoFastbootError('Thumb BL no longer targets verifier')
        elif location.architecture == 'aarch64':
            if replacement != AARCH64_NOP:
                raise OppoFastbootError('Unexpected AArch64 replacement bytes')
            target = _decode_aarch64_bl(payload, location.base_va, offset)
            if target != location.function_va:
                raise OppoFastbootError('AArch64 BL no longer targets verifier')
        else:
            raise OppoFastbootError(
                f'Unsupported OPPO architecture: {location.architecture}'
            )
    else:
        raise OppoFastbootError(
            f'Unsupported OPPO locator method: {location.method}'
        )

    patched = payload[:offset] + replacement + payload[offset + len(original) :]
    verify_oppo_fastboot_payload(payload, patched, location)
    return patched


def verify_oppo_fastboot_payload(
    original: bytes,
    patched: bytes,
    location: OppoFastbootLocation,
) -> None:
    """Verify an exact, size-preserving OPPO payload mutation."""
    offset = location.patch_offset
    size = len(location.original)
    if len(original) != len(patched):
        raise OppoFastbootError('OPPO LK payload size changed')
    if patched[:offset] != original[:offset]:
        raise OppoFastbootError('Unexpected bytes changed before OPPO patch')
    if patched[offset : offset + size] != location.replacement:
        raise OppoFastbootError('OPPO replacement bytes do not match')
    if patched[offset + size :] != original[offset + size :]:
        raise OppoFastbootError('Unexpected bytes changed after OPPO patch')


def _parsed_region_end(image: LkImage) -> int:
    ends = [
        item.end_offset
        for partition in image.partitions.values()
        for item in (partition, *partition.certs)
    ]
    if not ends:
        raise OppoFastbootError('LK container has no parsed partitions')
    return max(ends)


def preserve_oppo_trailing_data(
    image: LkImage, original_container: bytes
) -> None:
    """Restore fixed-size dump padding after an LK payload rebuild."""
    original_image = LkImage(original_container)
    original_end = _parsed_region_end(original_image)
    if len(image.contents) != original_end:
        raise OppoFastbootError(
            'OPPO payload rebuild changed the parsed container size before '
            'cert bypass'
        )
    image.contents = bytearray(image.contents) + bytearray(
        original_container[original_end:]
    )


def _header_without_data_size(header: Any) -> bytes:
    normalized = copy(header)
    normalized.data_size = 0
    return bytes(normalized)


def verify_oppo_fastboot_output(
    original_container: bytes,
    output_path: str,
    location: OppoFastbootLocation,
    cert_bypass_mode: CertBypassMode | str,
) -> None:
    """Reparse and verify a rebuilt/cert-bypassed LK container."""
    original_image = LkImage(original_container)
    output_image = LkImage(output_path)
    original_names = list(original_image.partitions)
    output_names = list(output_image.partitions)
    if output_names != original_names:
        raise OppoFastbootError('LK partition order changed in output')

    for name in original_names:
        before = original_image.partitions[name]
        after = output_image.partitions[name]
        if before.lk_address != after.lk_address:
            raise OppoFastbootError(
                f'Partition load address changed in output: {name}'
            )
        if bytes(before.header) != bytes(after.header):
            raise OppoFastbootError(
                f'Partition header changed in output: {name}'
            )
        if name == 'lk':
            verify_oppo_fastboot_payload(
                bytes(before.data), bytes(after.data), location
            )
        elif bytes(before.data) != bytes(after.data):
            raise OppoFastbootError(
                f'Unrelated partition payload changed in output: {name}'
            )

        before_certs = {cert.header.name: cert for cert in before.certs}
        after_certs = {cert.header.name: cert for cert in after.certs}
        if list(before_certs) != list(after_certs):
            raise OppoFastbootError(
                f'Certificate layout changed in output: {name}'
            )
        for cert_name, old_cert in before_certs.items():
            new_cert = after_certs[cert_name]
            if name == 'lk' and old_cert is before.cert2:
                if _header_without_data_size(
                    old_cert.header
                ) != _header_without_data_size(new_cert.header):
                    raise OppoFastbootError(
                        'LK cert2 header changed outside its data size'
                    )
                continue
            if bytes(old_cert.header) != bytes(new_cert.header):
                raise OppoFastbootError(
                    f'Unexpected certificate header change: {name} {cert_name}'
                )
            if bytes(old_cert.data) != bytes(new_cert.data):
                raise OppoFastbootError(
                    f'Unexpected certificate change: {name} {cert_name}'
                )

    original_end = _parsed_region_end(original_image)
    output_end = _parsed_region_end(output_image)
    growth = output_end - original_end
    if growth < 0:
        raise OppoFastbootError(
            'Parsed LK container region unexpectedly shrank'
        )
    original_tail = bytes(original_image.contents[original_end:])
    output_tail = bytes(output_image.contents[output_end:])
    uniform_padding = (
        bool(original_tail)
        and original_tail[0] in (0x00, 0xFF)
        and original_tail.count(original_tail[0]) == len(original_tail)
    )
    if growth and uniform_padding and len(original_tail) >= growth:
        expected_tail = original_tail[growth:]
    else:
        expected_tail = original_tail
    if output_tail != expected_tail:
        raise OppoFastbootError(
            'Trailing LK container data was not preserved exactly'
        )

    original_lk = original_image.partitions.get('lk')
    output_lk = output_image.partitions.get('lk')
    if (
        original_lk is None
        or original_lk.cert2 is None
        or output_lk is None
        or output_lk.cert2 is None
    ):
        raise OppoFastbootError('LK cert2 is missing from input or output')

    header_hash, image_hash = output_lk.compute_hashes()
    mode = CertBypassMode(cert_bypass_mode)
    if mode is CertBypassMode.OVERRIDE:
        expected_cert2 = build_bypass_cert2_override(
            bytes(original_lk.cert2.data), header_hash, image_hash
        )
    else:
        expected_cert2 = build_bypass_cert2_wrap(
            bytes(original_lk.cert2.data), header_hash, image_hash
        )
    if bytes(output_lk.cert2.data) != expected_cert2:
        raise OppoFastbootError(
            'Output LK cert2 is not the exact bypass certificate for the '
            'patched header and payload'
        )
