#!/usr/bin/env python3
"""
Usage:
    python superpin.py --secret secret.bin --deviceid deviceid.bin
    python superpin.py --secret secret.bin --key-hex 00112233...
    python superpin.py --selftest
    python superpin.py --scan "C:\\path\\to\\dump"
"""

import argparse
import os
import struct
import sys

DELTA = 0x9E3779B9
MASK = 0xFFFFFFFF
PAYLOAD = 0x294


# ---------------------------------------------------------------- TEA
def tea_encrypt_block(v0, v1, k):
    s = 0
    for _ in range(32):
        s = (s + DELTA) & MASK
        v0 = (v0 + ((((v1 << 4) + k[0]) & MASK) ^ ((v1 + s) & MASK) ^ ((v1 >> 5) + k[1]))) & MASK
        v1 = (v1 + ((((v0 << 4) + k[2]) & MASK) ^ ((v0 + s) & MASK) ^ ((v0 >> 5) + k[3]))) & MASK
    return v0, v1


def tea_decrypt_block(v0, v1, k):
    s = (DELTA * 32) & MASK
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) + k[2]) & MASK) ^ ((v0 + s) & MASK) ^ ((v0 >> 5) + k[3]))) & MASK
        v0 = (v0 - ((((v1 << 4) + k[0]) & MASK) ^ ((v1 + s) & MASK) ^ ((v1 >> 5) + k[1]))) & MASK
        s = (s - DELTA) & MASK
    return v0, v1


def tea_crypt_buf(data, key16, encrypt):
    buf = bytearray(data)
    k = struct.unpack("<4I", key16)
    blocks, rem = len(buf) // 8, len(buf) & 7
    for i in range(blocks):
        v0, v1 = struct.unpack_from("<2I", buf, i * 8)
        if encrypt:
            v0, v1 = tea_encrypt_block(v0, v1, k)
        else:
            v0, v1 = tea_decrypt_block(v0, v1, k)
        struct.pack_into("<2I", buf, i * 8, v0, v1)
    # tail: same operation for both directions (XOR)
    for i in range(rem):
        buf[len(buf) - 1 - i] ^= key16[i & 3]
    return bytes(buf)


# ---------------------------------------------------------------- helpers
def wstr(data, off, size):
    raw = bytes(data[off:off + size])
    end = len(raw)
    for i in range(0, len(raw) - 1, 2):
        if raw[i] == 0 and raw[i + 1] == 0:
            end = i
            break
    raw = raw[:end]
    try:
        return raw.decode("utf-16le")
    except UnicodeDecodeError:
        return "".join(chr(b) if 32 <= b < 127 else "." for b in raw[::2])


def key_from_devid(devid):
    if len(devid) < 8:
        raise SystemExit("deviceid.bin too short (need at least 8 bytes)")
    off = struct.unpack_from("<I", devid, 4)[0]
    if off + 16 > len(devid):
        raise SystemExit("DEVICEID offset %d out of range (blob is %d bytes)" % (off, len(devid)))
    return devid[off:off + 16]


def hexdump(data, base=0):
    out = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join("%02x" % b for b in chunk)
        tx = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append("%08x  %-47s  %s" % (base + i, hx, tx))
    return "\n".join(out)


def decode(secret, key16):
    plain = tea_crypt_buf(secret[:PAYLOAD], key16, encrypt=False)
    flags = struct.unpack_from("<3I", plain, 0)
    pin = wstr(plain, 0x0C, 0x40)
    spin = wstr(plain, 0x4C, 0x40)
    r_pin = struct.unpack_from("<I", plain, 0x6C)[0]
    r_spin = struct.unpack_from("<I", plain, 0x70)[0]
    factory = wstr(plain, 0x74, 0x40)
    tail = None
    if len(secret) >= 0x298:
        tail = struct.unpack_from("<I", secret, 0x294)[0]
    return {
        "plain": plain,
        "flags": flags,
        "pin": pin,
        "superpin": spin,
        "retries": (r_pin, r_spin),
        "factory": factory,
        "tail": tail,
    }


# ---------------------------------------------------------------- modes
def selftest():
    # Wheeler & Needham reference vector: zero key, zero block.
    k = struct.unpack("<4I", b"\x00" * 16)
    c0, c1 = tea_encrypt_block(0, 0, k)
    ok_vec = (c0 == 0x41EA3A0A and c1 == 0x94BAA940)
    print("reference vector: %08x %08x  %s" % (c0, c1, "OK" if ok_vec else "MISMATCH"))

    import random
    rnd = random.Random(1234)
    ok_round = True
    for n in (0x294, 0x298, 8, 13, 0x1000):
        plain = bytes(rnd.randrange(256) for _ in range(n))
        key = bytes(rnd.randrange(256) for _ in range(16))
        blob = tea_crypt_buf(plain, key, encrypt=True)
        back = tea_crypt_buf(blob, key, encrypt=False)
        if back != plain:
            ok_round = False
            print("round-trip FAILED for len 0x%x" % n)
    print("round-trip: %s" % ("OK" if ok_round else "FAILED"))
    return 0 if (ok_vec and ok_round) else 1


def scan(root):
    """Look for a cleartext SuperPIN/PIN in a dump or on disk."""
    needles = [b"SuperPIN", b"SuperPin", b"superpin", b"SUPERPIN"]
    found = 0
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                b = open(p, "rb").read()
            except OSError:
                continue
            for n in needles:
                for blob, tag in ((n, "ascii"), (n.decode().encode("utf-16le"), "utf16")):
                    start = 0
                    while True:
                        i = b.find(blob, start)
                        if i < 0:
                            break
                        start = i + 1
                        if tag == "ascii":
                            ctx = b[max(0, i - 48):i + 96].decode("latin-1", "replace")
                        else:
                            ctx = b[max(0, i - 96):i + 192].decode("utf-16le", "replace")
                        ctx = "".join(c if 32 <= ord(c) < 127 else "." for c in ctx)
                        print("%s [%s] @0x%x\n    %s" % (p, tag, i, ctx))
                        found += 1
    print("\n%d hit(s). A stored SuperPIN would appear as a short digit string "
          "next to these markers; UI strings like \"Incorrect SuperPIN!\" are not a PIN."
          % found)
    return 0


def main():
    ap = argparse.ArgumentParser(description="Decode the GoPal PIN secret blob")
    ap.add_argument("--secret", help="raw READ_SECRET dump (0x294/0x298/0x400 bytes)")
    ap.add_argument("--deviceid", help="raw GET_DEVICEID dump (0x64 bytes)")
    ap.add_argument("--key-hex", help="override: 32 hex chars = 16-byte TEA key")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--scan", metavar="PATH", help="search a dump/disk for cleartext PINs")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if args.scan:
        return scan(args.scan)
    if not args.secret:
        ap.error("--secret is required (or use --selftest / --scan)")

    secret = open(args.secret, "rb").read()
    if len(secret) < PAYLOAD:
        raise SystemExit("secret file is 0x%x bytes, need at least 0x%x" % (len(secret), PAYLOAD))

    if args.key_hex:
        key = bytes.fromhex(args.key_hex)
        if len(key) != 16:
            raise SystemExit("--key-hex must be 16 bytes")
    elif args.deviceid:
        key = key_from_devid(open(args.deviceid, "rb").read())
    else:
        ap.error("need --deviceid or --key-hex")

    r = decode(secret, key)
    f = r["flags"]
    print("secret file : %s (%d bytes)" % (args.secret, len(secret)))
    print("flags       : %d %d %d   -> PIN lock %s" %
          (f[0], f[1], f[2], "ACTIVE" if 1 in f else "not active"))
    print("PIN         : %r" % r["pin"])
    print("SuperPIN    : %r" % r["superpin"])
    print("retries     : PIN=%d SuperPIN=%d" % r["retries"])
    print("factory     : %r" % r["factory"])
    if r["tail"] is not None:
        print("trailer     : 0x%08x" % r["tail"])
    print("\n--- decrypted 0x294 payload ---")
    print(hexdump(r["plain"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
