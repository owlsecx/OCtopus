from __future__ import annotations

import base64
from pathlib import Path

from .banner_ui import err, section, warn
from .color_engine import C, clr

def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    printable = sum(1 for x in b if 9 <= x <= 13 or 32 <= x <= 126)
    return printable / len(b)


def _fmt_bytes(b: bytes) -> str:
    if _printable_ratio(b) >= 0.85:
        return b.decode("utf-8", errors="replace")
    return b.hex(" ")


def _decode_attempts(raw: bytes):
    """Return list of (codec, ok, output-str) attempts for the given bytes."""
    import binascii, gzip, zlib, codecs, urllib.parse
    results = []
    text = raw.decode("utf-8", errors="ignore").strip()

    # base64 (standard)
    try:
        dec = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        if dec and _printable_ratio(dec) >= 0.6:
            results.append(("base64", True, _fmt_bytes(dec)))
    except Exception:
        pass
    # base64 url-safe
    try:
        dec = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        if dec and _printable_ratio(dec) >= 0.6 and ("-" in text or "_" in text):
            results.append(("base64url", True, _fmt_bytes(dec)))
    except Exception:
        pass
    # hex
    try:
        cleaned = text.replace(" ", "").replace("\n", "")
        if len(cleaned) >= 2 and len(cleaned) % 2 == 0:
            dec = bytes.fromhex(cleaned)
            results.append(("hex", True, _fmt_bytes(dec)))
    except Exception:
        pass
    # URL percent-encoding
    try:
        if "%" in text:
            dec = urllib.parse.unquote_to_bytes(text)
            if dec != raw:
                results.append(("url-decode", True, _fmt_bytes(dec)))
    except Exception:
        pass
    # ROT13
    try:
        results.append(("rot13", True, codecs.decode(text, "rot_13")))
    except Exception:
        pass
    # gzip
    try:
        if raw[:2] == b"\x1f\x8b":
            results.append(("gzip", True, _fmt_bytes(gzip.decompress(raw))))
    except Exception:
        pass
    # zlib
    try:
        results.append(("zlib", True, _fmt_bytes(zlib.decompress(raw))))
    except Exception:
        pass
    return results


def _smart_recursive_b64(text: str, depth: int = 8):
    """Peel repeated base64 layers; return list of (layer, decoded-text)."""
    import re as _re
    layers = []
    cur = text.strip()
    for i in range(depth):
        if len(cur) < 4 or not _re.fullmatch(r"[A-Za-z0-9+/_\-]+=*", cur):
            break
        try:
            dec = base64.b64decode(cur + "=" * (-len(cur) % 4), validate=False)
        except Exception:
            break
        if not dec or _printable_ratio(dec) < 0.6:
            break
        txt = dec.decode("utf-8", errors="replace")
        layers.append((i + 1, txt))
        cur = txt.strip()
    return layers


def decode_lab() -> None:
    section("Offline Multi-Codec Decoder")
    print(f"  {clr('[1]', C.GREEN)}  Decode a string (auto-detect all codecs)")
    print(f"  {clr('[2]', C.GREEN)}  Decode a file")
    print(f"  {clr('[3]', C.GREEN)}  Smart recursive base64 (peel nested layers)")
    print()
    try:
        sel = input(clr("  [»] Select [1-3]: ", C.CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return

    if sel == "1":
        data = input(clr("  [»] Input string: ", C.CYAN)).encode("utf-8", "ignore")
        attempts = _decode_attempts(data)
        section("Decode Results")
        if not attempts:
            warn("No codec produced a plausible decode.")
            return
        for codec, okflag, out in attempts:
            print(f"  {clr(f'[{codec}]', C.TEAL):<24} {clr(out[:400], C.WHITE)}")

    elif sel == "2":
        path = input(clr("  [»] File path: ", C.CYAN)).strip()
        if not Path(path).is_file():
            err(f"File not found: {path}")
            return
        try:
            raw = Path(path).read_bytes()
        except Exception as ex:
            err(f"Cannot read file: {ex}")
            return
        attempts = _decode_attempts(raw[:1_000_000])
        section("Decode Results")
        if not attempts:
            warn("No codec produced a plausible decode.")
            return
        for codec, okflag, out in attempts:
            print(f"  {clr(f'[{codec}]', C.TEAL):<24} {clr(out[:400], C.WHITE)}")

    elif sel == "3":
        data = input(clr("  [»] Base64 string: ", C.CYAN)).strip()
        layers = _smart_recursive_b64(data)
        section("Recursive Decode Layers")
        if not layers:
            warn("No base64 layers detected.")
            return
        for depth, txt in layers:
            print(f"  {clr(f'Layer {depth}', C.ORANGE):<18} {clr(txt[:400], C.WHITE)}")
    else:
        err("Unknown selection.")
