"""
SPDX-FileCopyrightText: 2025 Roger Ortiz <me@r0rt1z2.com>
SPDX-License-Identifier: GPL-3.0-or-later
"""

from pathlib import Path
from typing import Final

from lkpatcher.cert_bypass import CertBypassMode
from lkpatcher.config import PatcherConfig
from lkpatcher.exceptions import (
    ConfigurationError,
    InvalidIOFile,
    LkPatcherError,
    NoNeedlesFound,
    PatchValidationError,
)
from lkpatcher.oppo import (
    OppoFastbootError,
    OppoFastbootLocation,
    locate_oppo_fastboot_gate,
    patch_oppo_fastboot_gate,
    verify_oppo_fastboot_output,
    verify_oppo_fastboot_payload,
)
from lkpatcher.patcher import LkPatcher, PatchManager
from lkpatcher.xiaomi import (
    STOCK_XIAOMI_UNLOCK_MODULUS,
    XiaomiKeyError,
    load_rsa_modulus,
    normalize_rsa_modulus,
    replace_unique_modulus,
)

__version__: Final[str] = '4.3.0'
__author__: Final[str] = 'Roger Ortiz <me@r0rt1z2.com>'
__description__: Final[str] = 'MediaTek bootloader patcher'

module_path: Final[Path] = Path(__file__).parent
current_path: Final[Path] = Path.cwd()

__all__ = [
    'STOCK_XIAOMI_UNLOCK_MODULUS',
    'CertBypassMode',
    'ConfigurationError',
    'InvalidIOFile',
    'LkPatcher',
    'LkPatcherError',
    'NoNeedlesFound',
    'OppoFastbootError',
    'OppoFastbootLocation',
    'PatchManager',
    'PatchValidationError',
    'PatcherConfig',
    'XiaomiKeyError',
    '__author__',
    '__description__',
    '__version__',
    'current_path',
    'load_rsa_modulus',
    'locate_oppo_fastboot_gate',
    'module_path',
    'normalize_rsa_modulus',
    'patch_oppo_fastboot_gate',
    'replace_unique_modulus',
    'verify_oppo_fastboot_output',
    'verify_oppo_fastboot_payload',
]
