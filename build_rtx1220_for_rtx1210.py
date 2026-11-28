#!/usr/bin/env python3
"""RTX1220 (Rev.15.04.08, LIBR) を RTX1210 実機で外部メモリ起動するための
KADE ファームウェアパッケージを構築・検証する。

## 適用するパッチ（すべて実機 RAM VA、ロードベース 0x00030100 = file_off + 0x30100）

無改変の rtx1220.bin から実機互換に必須の 16 命令（すべて 4 バイトの即値置換・洞窟ゼロ）
のみを適用し、zopfli 再圧縮で 8 MiB 未満の KADE コンテナを生成する。

### 1. BootROM flromtable (0x00014000..0x00014B00) スロット番号の変換（13 命令）

Yamaha BootROM は起動時にフラッシュ操作 API ジャンプテーブルを RAM 0x00014000 に
0x100 バイト間隔で展開する。RTX1210 BootROM と RTX1220 BootROM のスロット対応:

    機能                      RTX1220      RTX1210
    flrom_open(mode)          0x14300  ->  0x14000   (0x00afaa78, 0x00afab9c)
    flrom_slot1(r3,r4,1)      0x14200  ->  0x14100   (0x00afacd8)
    flrom_close(handle)       0x14400  ->  0x14200   (0x00afadc8)
    flrom_get_addr(h,sec)     0x14500  ->  0x14300   (0x00afae30, 0x00afb00c)
    flrom_get_size(h,sec)     0x14600  ->  0x14400   (0x00afae70)
    flrom_slot5()             0x14100  ->  0x14500   (0x00afaeb0)
    flrom_erase_sector(h,sec) 0x14700  ->  0x14600   (0x00afaf14)
    flrom_write_off(...)      0x14800  ->  0x14700   (0x00afafdc)
    flrom_write_ptr(...)      0x14900  ->  0x14800   (0x00afb0ec)
    flrom_slot9()             0x14a00  ->  0x14900   (0x00afb190)
    flrom_slot10(...)         0x14b00  ->  0x14a00   (0x00afb1f4)

### 2. 外部メモリ起動イメージ配置アドレス 0x0F400000 -> 0x0F800000（3 命令）

RTX1210 の外部メモリ起動（*(u8*)0x00024008 == 1）ではコンテナが 0x0F800000 に
配置される。起動時に 0x0F400000 を参照する 3 命令を修正する:

    0x009a44e4: lis   r9, 0xf40        -> lis   r9, 0xf80        (USBHOST 照合)
    0x001d001c: lis   r9, 0xf40        -> lis   r9, 0xf80        (Web/Icon プール +0x2C 読出し)
    0x001d0038: addis r9, r9, 0xf40    -> addis r9, r9, 0xf80    (Web/Icon プール memcpy 元計算)

使い方:
    python3 build_rtx1220_for_rtx1210.py \\
        --input rtx1220.bin \\
        --output rtx1220_on_rtx1210.bin
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import pathlib
import struct
import sys
import zlib

try:
    import capstone
except ImportError:  # pragma: no cover
    capstone = None

try:
    import zopfli.gzip as zopfli_gzip
except ImportError:  # pragma: no cover
    zopfli_gzip = None

SRC_MAGIC = b"LIBR"
DST_MAGIC = b"KADE"
SRC_KEY = b"LIBRETTO"
DST_KEY = b"KADENZ"

HDR_LEN = 0x100
MAIN_OFF = 0x100
AUX_OFF_FIELD = 0x2C
SIZE_FIELD = 0x60
DIGEST_OFF = 0x64
NESTED_DIGEST_OFF = 0x50
SIZE_LIMIT = 8 * 1024 * 1024

# main 展開イメージの実機ロードベース (ヘッダー 0x100 B は 0x00030000 にコピーされる)
RAM_BASE = 0x00030100

# RTX1220 (Rev.15.04.08) 既知レイアウト
EXPECT_MAIN_OFF = 0x100
EXPECT_WEB_OFF = 0x6FE590
EXPECT_POOL_OFF = 0x7C4670
EXPECT_NESTED_OFF = 0x82EE68
EXPECT_FILE_SIZE = 0x832B9C
EXPECT_WEB_PLUS_POOL_LEN = 0x001308D8  # *(u32*)0x01125CAC (0x001d002c が参照)

# (RAM VA, 期待する元命令ワード, 書換え後命令ワード, 説明)
PATCHES: list[tuple[int, int, int, str]] = [
    # --- Group 1: BootROM flromtable (0x00014000..0x00014B00) スロット番号変換 ---
    (0x00AFAA78, 0x60004300, 0x60004000, "flrom_open (path 1): 0x14300 -> 0x14000"),
    (0x00AFAB9C, 0x60004300, 0x60004000, "flrom_open (path 2): 0x14300 -> 0x14000"),
    (0x00AFACD8, 0x60004200, 0x60004100, "flrom_slot1:         0x14200 -> 0x14100"),
    (0x00AFADC8, 0x60004400, 0x60004200, "flrom_close:         0x14400 -> 0x14200"),
    (0x00AFAE30, 0x60004500, 0x60004300, "flrom_get_addr:      0x14500 -> 0x14300"),
    (0x00AFAE70, 0x60004600, 0x60004400, "flrom_get_size:      0x14600 -> 0x14400"),
    (0x00AFAEB0, 0x60004100, 0x60004500, "flrom_slot5:         0x14100 -> 0x14500"),
    (0x00AFAF14, 0x60004700, 0x60004600, "flrom_erase_sector:  0x14700 -> 0x14600"),
    (0x00AFAFDC, 0x60004800, 0x60004700, "flrom_write_off:     0x14800 -> 0x14700"),
    (0x00AFB00C, 0x60004500, 0x60004300, "flrom_write_off vfy: 0x14500 -> 0x14300"),
    (0x00AFB0EC, 0x60004900, 0x60004800, "flrom_write_ptr:     0x14900 -> 0x14800"),
    (0x00AFB190, 0x60004A00, 0x60004900, "flrom_slot9:         0x14a00 -> 0x14900"),
    (0x00AFB1F4, 0x60004B00, 0x60004A00, "flrom_slot10:        0x14b00 -> 0x14a00"),
    # --- Group 2: 外部メモリ起動コンテナ配置アドレス 0x0F400000 -> 0x0F800000 ---
    (0x009A44E4, 0x3D200F40, 0x3D200F80, "USBHOST magic check: lis r9, 0xf40 -> 0xf80"),
    (0x001D001C, 0x3D200F40, 0x3D200F80, "Web/Icon pool hdr:   lis r9, 0xf40 -> 0xf80"),
    (0x001D0038, 0x3D290F40, 0x3D290F80, "Web/Icon pool base:  addis r9,r9,0xf40 -> 0xf80"),
]


def align4(value: int) -> int:
    return (value + 3) & ~3


def gzip_span(data: bytes, offset: int) -> tuple[int, bytes]:
    dec = zlib.decompressobj(31)
    raw = dec.decompress(data[offset:])
    if not dec.eof:
        raise ValueError(f"gzip at {offset:#x} did not terminate")
    used = len(data) - offset - len(dec.unused_data)
    crc, isize = struct.unpack("<II", data[offset + used - 8:offset + used])
    if crc != (zlib.crc32(raw) & 0xFFFFFFFF):
        raise ValueError(f"gzip at {offset:#x}: CRC32 mismatch")
    if isize != (len(raw) & 0xFFFFFFFF):
        raise ValueError(f"gzip at {offset:#x}: ISIZE mismatch")
    return used, raw


def hmac_md5(data: bytes, key: bytes, digest_off: int) -> bytes:
    body = data[:digest_off] + bytes(16) + data[digest_off + 16:]
    return hmac.new(key, body, hashlib.md5).digest()


def disasm_word(word: int, va: int) -> str:
    if capstone is None:
        return f"0x{word:08x}"
    md = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN)
    insns = list(md.disasm(struct.pack(">I", word), va))
    if not insns:
        return f"<invalid 0x{word:08x}>"
    return f"{insns[0].mnemonic} {insns[0].op_str}".strip()


def apply_patches(main_raw: bytes) -> bytearray:
    raw = bytearray(main_raw)

    pool_const = struct.unpack_from(">I", raw, 0x01125CAC - RAM_BASE)[0]
    if pool_const != EXPECT_WEB_PLUS_POOL_LEN:
        raise ValueError(
            f"*(u32*)0x01125CAC = {pool_const:#x}, expected {EXPECT_WEB_PLUS_POOL_LEN:#x}"
        )

    print("=== Applying 16 verified in-place patches (RAM_BASE = 0x00030100) ===")
    for va, old_word, new_word, desc in PATCHES:
        off = va - RAM_BASE
        got = struct.unpack_from(">I", raw, off)[0]
        if got != old_word:
            raise ValueError(
                f"RAM {va:#010x} (off {off:#x}): expected {old_word:#010x}, got {got:#010x}"
            )
        struct.pack_into(">I", raw, off, new_word)
        print(
            f"  0x{va:08x} (off 0x{off:06x}): "
            f"{disasm_word(old_word, va):24s} -> {disasm_word(new_word, va):24s} | {desc}"
        )
    return raw


def build(src: bytes, iterations: int) -> tuple[bytes, bytes, dict[str, object]]:
    if src[:4] != SRC_MAGIC:
        raise ValueError(f"input magic is {src[:4]!r}, expected {SRC_MAGIC!r}")
    if len(src) != EXPECT_FILE_SIZE:
        raise ValueError(f"input size {len(src)} != expected {EXPECT_FILE_SIZE}")
    if hmac_md5(src, SRC_KEY, DIGEST_OFF) != src[DIGEST_OFF:DIGEST_OFF + 16]:
        raise ValueError("input HMAC-MD5 does not match LIBRETTO")

    main_len, main_raw = gzip_span(src, EXPECT_MAIN_OFF)
    web_off = align4(EXPECT_MAIN_OFF + main_len)
    if web_off != EXPECT_WEB_OFF:
        raise ValueError(f"web offset {web_off:#x} != expected {EXPECT_WEB_OFF:#x}")

    web_len, _ = gzip_span(src, web_off)
    pool_off = align4(web_off + web_len)
    if pool_off != EXPECT_POOL_OFF:
        raise ValueError(f"pool offset {pool_off:#x} != expected {EXPECT_POOL_OFF:#x}")

    nested_off = struct.unpack_from(">I", src, AUX_OFF_FIELD)[0]
    if nested_off != EXPECT_NESTED_OFF:
        raise ValueError(f"nested offset {nested_off:#x} != expected {EXPECT_NESTED_OFF:#x}")
    if struct.unpack_from(">I", src, SIZE_FIELD)[0] != EXPECT_FILE_SIZE:
        raise ValueError("header file-size field mismatch")

    web = src[web_off:web_off + web_len]
    pool = src[pool_off:nested_off]
    nested = bytearray(src[nested_off:])
    if hmac_md5(bytes(nested), SRC_KEY, NESTED_DIGEST_OFF) != bytes(
        nested[NESTED_DIGEST_OFF:NESTED_DIGEST_OFF + 16]
    ):
        raise ValueError("nested HMAC-MD5 does not match LIBRETTO")

    patched_main = bytes(apply_patches(main_raw))

    if zopfli_gzip is None:
        raise RuntimeError("zopfli is not installed: pip install zopfli")
    print(f"\nRecompressing patched main ({len(patched_main):,} B) with zopfli (iter={iterations})...")
    new_main = zopfli_gzip.compress(patched_main, numiterations=iterations, blocksplitting=True)
    new_main = src[EXPECT_MAIN_OFF:EXPECT_MAIN_OFF + 10] + new_main[10:]
    if zlib.decompress(new_main, 31) != patched_main:
        raise ValueError("recompressed main does not round-trip")

    new_web_off = align4(MAIN_OFF + len(new_main))
    new_pool_off = align4(new_web_off + len(web))
    new_nested_off = new_pool_off + len(pool)
    new_size = new_nested_off + len(nested)

    if new_nested_off - new_web_off != EXPECT_WEB_PLUS_POOL_LEN:
        raise ValueError(
            f"nested_off - web_off = {new_nested_off - new_web_off:#x} "
            f"!= expected {EXPECT_WEB_PLUS_POOL_LEN:#x}"
        )
    if new_size >= SIZE_LIMIT:
        raise ValueError(f"output size {new_size:,} >= {SIZE_LIMIT:,} (8 MiB)")

    out = bytearray(new_size)
    out[0:HDR_LEN] = src[0:HDR_LEN]
    out[MAIN_OFF:MAIN_OFF + len(new_main)] = new_main
    out[new_web_off:new_web_off + len(web)] = web
    out[new_pool_off:new_pool_off + len(pool)] = pool
    out[new_nested_off:new_nested_off + len(nested)] = nested

    nb = bytearray(out[new_nested_off:])
    nb[NESTED_DIGEST_OFF:NESTED_DIGEST_OFF + 16] = bytes(16)
    nested_digest = hmac.new(DST_KEY, bytes(nb), hashlib.md5).digest()
    out[new_nested_off + NESTED_DIGEST_OFF:new_nested_off + NESTED_DIGEST_OFF + 16] = nested_digest

    out[0:4] = DST_MAGIC
    struct.pack_into(">I", out, AUX_OFF_FIELD, new_nested_off)
    struct.pack_into(">I", out, SIZE_FIELD, new_size)
    out[DIGEST_OFF:DIGEST_OFF + 16] = bytes(16)
    main_digest = hmac.new(DST_KEY, bytes(out), hashlib.md5).digest()
    out[DIGEST_OFF:DIGEST_OFF + 16] = main_digest

    info: dict[str, object] = {
        "old_size": len(src),
        "new_size": new_size,
        "headroom": SIZE_LIMIT - new_size,
        "main_old": main_len,
        "main_new": len(new_main),
        "main_raw": len(main_raw),
        "web_off": new_web_off,
        "web_len": len(web),
        "pool_off": new_pool_off,
        "pool_len": len(pool),
        "nested_off": new_nested_off,
        "nested_len": len(nested),
        "main_digest": main_digest.hex(),
        "nested_digest": nested_digest.hex(),
        "md5": hashlib.md5(out).hexdigest(),
        "sha256": hashlib.sha256(out).hexdigest(),
    }
    return bytes(out), main_raw, info


def verify(out: bytes, src: bytes, orig_main_raw: bytes, info: dict[str, object]) -> list[str]:
    problems: list[str] = []

    if out[:4] != DST_MAGIC:
        problems.append("magic is not KADE")
    if len(out) >= SIZE_LIMIT:
        problems.append(f"size {len(out)} >= 8 MiB")
    if struct.unpack_from(">I", out, SIZE_FIELD)[0] != len(out):
        problems.append("size field (+0x60) mismatch")
    nested_off = struct.unpack_from(">I", out, AUX_OFF_FIELD)[0]
    if nested_off != info["nested_off"]:
        problems.append("aux offset (+0x2C) mismatch")
    if hmac_md5(out, DST_KEY, DIGEST_OFF) != out[DIGEST_OFF:DIGEST_OFF + 16]:
        problems.append("outer KADENZ HMAC-MD5 mismatch")

    nested = out[nested_off:]
    if hmac_md5(nested, DST_KEY, NESTED_DIGEST_OFF) != nested[NESTED_DIGEST_OFF:NESTED_DIGEST_OFF + 16]:
        problems.append("nested KADENZ HMAC-MD5 mismatch")

    main_len, out_main_raw = gzip_span(out, MAIN_OFF)
    web_off = align4(MAIN_OFF + main_len)
    if web_off != info["web_off"]:
        problems.append("web_off mismatch")
    web_len, _ = gzip_span(out, web_off)
    pool_off = align4(web_off + web_len)
    if pool_off != info["pool_off"]:
        problems.append("pool_off mismatch")
    if nested_off - web_off != EXPECT_WEB_PLUS_POOL_LEN:
        problems.append(f"nested_off - web_off = {nested_off - web_off:#x} != {EXPECT_WEB_PLUS_POOL_LEN:#x}")
    aux_off = nested_off + HDR_LEN
    aux_len, _ = gzip_span(out, aux_off)
    tail = out[aux_off + aux_len:]
    if len(tail) > 3 or any(tail):
        problems.append("unexpected trailing bytes after aux gzip")

    if out[web_off:web_off + web_len] != src[EXPECT_WEB_OFF:EXPECT_WEB_OFF + web_len]:
        problems.append("web gzip bytes differ from rtx1220.bin")
    if out[pool_off:nested_off] != src[EXPECT_POOL_OFF:EXPECT_NESTED_OFF]:
        problems.append("pool bytes differ from rtx1220.bin")
    if out[nested_off + NESTED_DIGEST_OFF + 16:] != src[EXPECT_NESTED_OFF + NESTED_DIGEST_OFF + 16:]:
        problems.append("nested aux bytes after digest differ from rtx1220.bin")
    if out[0x08:0x2C] != src[0x08:0x2C] or out[0x30:0x50] != src[0x30:0x50] or out[0x74:HDR_LEN] != src[0x74:HDR_LEN]:
        problems.append("unexpected outer header bytes changed")

    if len(out_main_raw) != len(orig_main_raw):
        problems.append("main uncompressed length changed")
    else:
        expected_diff_words = {va - RAM_BASE: (old_w, new_w) for va, old_w, new_w, _ in PATCHES}
        nw = len(orig_main_raw) // 4
        orig_words = struct.unpack_from(f">{nw}I", orig_main_raw, 0)
        out_words = struct.unpack_from(f">{nw}I", out_main_raw, 0)
        actual_diffs = {}
        for i in range(nw):
            if orig_words[i] != out_words[i]:
                actual_diffs[i * 4] = (orig_words[i], out_words[i])
        if actual_diffs != expected_diff_words:
            extra = set(actual_diffs) - set(expected_diff_words)
            missing = set(expected_diff_words) - set(actual_diffs)
            problems.append(
                f"word diff mismatch: extra={[hex(RAM_BASE+x) for x in sorted(extra)]}, "
                f"missing={[hex(RAM_BASE+x) for x in sorted(missing)]}"
            )
        rem = nw * 4
        if orig_main_raw[rem:] != out_main_raw[rem:]:
            problems.append("trailing bytes in main_raw differ")

    return problems


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="rtx1220.bin")
    ap.add_argument("--output", default="rtx1220_on_rtx1210.bin")
    ap.add_argument("--iterations", type=int, default=15)
    args = ap.parse_args()

    src_path = pathlib.Path(args.input)
    dst_path = pathlib.Path(args.output)
    src = src_path.read_bytes()

    out, orig_main_raw, info = build(src, args.iterations)
    problems = verify(out, src, orig_main_raw, info)
    if problems:
        print("VERIFICATION FAILED:", file=sys.stderr)
        for p in problems:
            print("  -", p, file=sys.stderr)
        raise SystemExit(1)

    dst_path.write_bytes(out)
    print("\n=== Build & Verification Summary ===")
    print(f"  input           {src_path} ({info['old_size']:,} B, LIBR)")
    print(f"  output          {dst_path} ({info['new_size']:,} B, KADE, 8 MiB - {info['headroom']:,} B)")
    print(f"  main gzip       {info['main_old']:,} -> {info['main_new']:,} B (raw {info['main_raw']:,} B)")
    print(
        f"  layout          main@0x100 web@0x{info['web_off']:X} "
        f"pool@0x{info['pool_off']:X} nested@0x{info['nested_off']:X} "
        f"(nested-web = 0x{info['nested_off'] - info['web_off']:X})"
    )
    print(f"  outer  HMAC-MD5 {info['main_digest']} (KADENZ)")
    print(f"  nested HMAC-MD5 {info['nested_digest']} (KADENZ)")
    print(f"  file   MD5      {info['md5']}")
    print(f"  file   SHA-256  {info['sha256']}")
    print("  status          ALL CHECKS PASSED (16 exact word patches, 0 caves, HMAC/CRC/ISIZE/layout OK)")


if __name__ == "__main__":
    main()
