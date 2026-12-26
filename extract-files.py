#!/usr/bin/env -S PYTHONPATH=../../../tools/extract-utils python3
#
# SPDX-FileCopyrightText: The LineageOS Project
# SPDX-License-Identifier: Apache-2.0
#

import hashlib
import struct

from extract_utils.fixups_blob import (
    blob_fixup,
    blob_fixups_user_type,
)
from extract_utils.fixups_lib import (
    lib_fixups,
    lib_fixups_user_type,
)
from extract_utils.main import (
    ExtractUtils,
    ExtractUtilsModule,
)

namespace_imports = [
    'device/infinix/X6886',
    'hardware/mediatek',
]

SYM_UEVENT = '_ZN6goodix18tran_uevent_handleEPKci'
SYM_HBM_THREAD = '_ZN6goodix25CustomizedFingerprintCore25gfHbmEventDetectingThreadEPv'
SYM_ENABLE = '_ZN6goodix6Device6enableEv'
UI_READY_OFF = 0x1B4
NOP = 0xD503201F


class _Elf64:
    def __init__(self, data: bytearray):
        self.d = data
        if data[:4] != b'\x7fELF' or data[4] != 2 or data[18:20] != struct.pack('<H', 183):
            raise RuntimeError('Not an ELF64 AArch64 binary')
        (shoff,) = struct.unpack_from('<Q', data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
        (phoff,) = struct.unpack_from('<Q', data, 0x20)
        phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
        self.secs = []
        for i in range(shnum):
            name, typ, _flags, addr, off, size, link, _info, _align, entsize = (
                struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize)
            )
            self.secs.append(
                dict(name=name, type=typ, addr=addr, off=off, size=size, link=link, entsize=entsize)
            )
        shstr = self.secs[shstrndx]
        for s in self.secs:
            s['sname'] = self._cstr(shstr['off'] + s['name'])
        self.loads = []
        for i in range(phnum):
            p_type, _fl, p_off, p_va, _pa, p_fsz, _msz, _al = struct.unpack_from(
                '<IIQQQQQQ', data, phoff + i * phentsize
            )
            if p_type == 1:
                self.loads.append((p_va, p_off, p_fsz))
        self.syms = self._dynsyms()

    def _cstr(self, off: int) -> str:
        end = self.d.index(b'\0', off)
        return self.d[off:end].decode('latin1')

    def sec(self, name: str) -> dict:
        for s in self.secs:
            if s['sname'] == name:
                return s
        raise RuntimeError(f'Section {name} missing')

    def _dynsyms(self) -> dict:
        ds = self.sec('.dynsym')
        strtab = self.secs[ds['link']]
        out = {}
        for i in range(ds['size'] // 24):
            name, _info, _other, shndx, value, size = struct.unpack_from(
                '<IBBHQQ', self.d, ds['off'] + i * 24
            )
            if shndx == 0 or not value:
                continue
            out[self._cstr(strtab['off'] + name)] = (value, size)
        return out

    def va2off(self, va: int) -> int:
        for p_va, p_off, p_fsz in self.loads:
            if p_va <= va < p_va + p_fsz:
                return va - p_va + p_off
        raise RuntimeError(f'VMA 0x{va:x} not mapped')

    def u32(self, va: int) -> int:
        return struct.unpack_from('<I', self.d, self.va2off(va))[0]

    def put32(self, va: int, val: int) -> None:
        struct.pack_into('<I', self.d, self.va2off(va), val)

    def symbol(self, name: str) -> tuple[int, int]:
        if name not in self.syms:
            raise RuntimeError(f'Symbol {name} not found')
        return self.syms[name]

    def plt_stub(self, func: str) -> int:
        ds = self.sec('.dynsym')
        strtab = self.secs[ds['link']]
        rp = self.sec('.rela.plt')
        got = None
        for i in range(rp['size'] // 24):
            r_off, r_info, _ = struct.unpack_from('<QQq', self.d, rp['off'] + i * 24)
            si = r_info >> 32
            name, *_ = struct.unpack_from('<IBBHQQ', self.d, ds['off'] + si * 24)
            if self._cstr(strtab['off'] + name) == func:
                got = r_off
                break
        if got is None:
            raise RuntimeError(f'PLT relocation for {func} missing')
        plt = self.sec('.plt')
        for va in range(plt['addr'], plt['addr'] + plt['size'] - 8, 4):
            w0, w1 = self.u32(va), self.u32(va + 4)
            if (w0 & 0x9F00001F) == 0x90000010 and (w1 & 0xFFC003FF) == 0xF9400211:
                immlo, immhi = (w0 >> 29) & 3, (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (va & ~0xFFF) + (imm << 12)
                if page + ((w1 >> 10) & 0xFFF) * 8 == got:
                    return va
        raise RuntimeError(f'PLT stub {func} not found')


def _enc_bl(src: int, dst: int) -> int:
    off = (dst - src) >> 2
    if not -(1 << 25) <= off < (1 << 25):
        raise RuntimeError('BL target out of range')
    return 0x94000000 | (off & 0x3FFFFFF)


def _enc_movw(rd: int, imm16: int) -> int:
    return 0x52800000 | (imm16 << 5) | rd


def _is_bl_to(w: int, pc: int, target: int) -> bool:
    return (w & 0xFC000000) == 0x94000000 and _enc_bl(pc, target) == w


def patch_libgf_hal(ctx, file, file_path: str, *args, **kwargs):
    """Apply the 10-instruction Goodix UDFPS patch for AOSP AIDL v3 FOD HAL."""
    delay_us = 30000
    with open(file_path, 'rb') as f:
        data = bytearray(f.read())

    elf = _Elf64(data)
    writes = []

    # 1. tran_uevent_handle: usleep(30000) + return 1
    va, size = elf.symbol(SYM_UEVENT)
    if size < 24:
        raise RuntimeError('tran_uevent_handle too short')
    usleep = elf.plt_stub('usleep')
    new = [
        0xA9BF7BFD,
        _enc_movw(0, delay_us),
        _enc_bl(va + 8, usleep),
        _enc_movw(0, 1),
        0xA8C17BFD,
        0xD65F03C0,
    ]
    cur = [elf.u32(va + 4 * i) for i in range(6)]
    for i, w in enumerate(new):
        if cur[i] != w:
            writes.append((va + 4 * i, w))

    # 2. gfHbmEventDetectingThread: NOP uiReadyStatus gate (3 instructions)
    va, size = elf.symbol(SYM_HBM_THREAD)
    hits = []
    for pc in range(va, va + size - 8, 4):
        a, b, c = elf.u32(pc), elf.u32(pc + 4), elf.u32(pc + 8)
        if (
            (a & 0xFFC00000) == 0xB9400000
            and ((a >> 10) & 0xFFF) * 4 == UI_READY_OFF
            and (b & 0xFFFFFC1F) == 0x7100041F
            and ((b >> 5) & 0x1F) == (a & 0x1F)
            and (c & 0xFF00001F) == 0x54000001
        ):
            hits.append(pc)
    if len(hits) == 1:
        pc = hits[0]
        writes.extend([(pc, NOP), (pc + 4, NOP), (pc + 8, NOP)])
    elif len(hits) > 1:
        raise RuntimeError('Ambiguous uiReadyStatus gate in gfHbmEventDetectingThread')
    else:
        already = any(
            elf.u32(pc) == elf.u32(pc + 4) == elf.u32(pc + 8) == NOP
            for pc in range(va, va + size - 8, 4)
        )
        if not already:
            raise RuntimeError('uiReadyStatus gate not found in gfHbmEventDetectingThread')

    # 3. Device::enable: cbz w0 -> unconditional b after ioctl init (1 instruction)
    va, size = elf.symbol(SYM_ENABLE)
    ioctl = elf.plt_stub('ioctl')
    found_init = False
    for pc in range(va, va + size - 4, 4):
        if not _is_bl_to(elf.u32(pc), pc, ioctl):
            continue
        nxt = elf.u32(pc + 4)
        if (nxt & 0xFF00001F) == 0x34000000:
            imm = (nxt >> 5) & 0x7FFFF
            if imm & (1 << 18):
                imm -= 1 << 19
            tgt = pc + 4 + imm * 4
            writes.append((pc + 4, 0x14000000 | (((tgt - (pc + 4)) >> 2) & 0x3FFFFFF)))
            found_init = True
            break
        if (nxt & 0xFC000000) == 0x14000000:
            found_init = True
            break
    if not found_init:
        raise RuntimeError('bl ioctl + cbz w0 not found in Device::enable')

    if writes:
        for w_va, w_val in writes:
            elf.put32(w_va, w_val)
        with open(file_path, 'wb') as f:
            f.write(data)
        print(
            f'patch_libgf_hal: patched {len(writes)} instructions '
            f'(sha256={hashlib.sha256(bytes(data)).hexdigest()[:16]}...)'
        )


lib_fixups: lib_fixups_user_type = {
    **lib_fixups,
}

blob_fixups: blob_fixups_user_type = {
    (
        'odm/lib64/libgf_hal.so',
    ): blob_fixup()
        .call(patch_libgf_hal, need_tmp_dir=False),
}  # fmt: skip

module = ExtractUtilsModule(
    'X6886',
    'infinix',
    device_rel_path='device/infinix/X6886',
    blob_fixups=blob_fixups,
    lib_fixups=lib_fixups,
    namespace_imports=namespace_imports,
)

if __name__ == '__main__':
    utils = ExtractUtils.device(module)
    utils.run()
