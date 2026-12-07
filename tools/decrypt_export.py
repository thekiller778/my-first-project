#!/usr/bin/env python3
"""Open a document downloaded from the portal (.immenc) with the passphrase you chose.

    python tools/decrypt_export.py passport_scan.immenc            # writes passport_scan.pdf/.jpg/.png
    python tools/decrypt_export.py passport_scan.immenc -o out.pdf
Needs: pip install cryptography
"""
import argparse
import getpass
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"IMMENC1\n"


def sniff_ext(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return ".pdf"
    if data[:3] == b"\xff\xd8\xff":
        return ".jpg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ".png"
    return ".bin"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", type=Path)
    ap.add_argument("-o", "--output", type=Path)
    args = ap.parse_args()
    blob = args.file.read_bytes()
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28:
        sys.exit("This is not a portal export file.")
    salt, nonce, ciphertext = blob[8:24], blob[24:36], blob[36:]
    key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(getpass.getpass("Passphrase: ").encode())
    try:
        data = AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
    except InvalidTag:
        sys.exit("Wrong passphrase, or the file was modified.")
    out = args.output or args.file.with_suffix(sniff_ext(data))
    out.write_bytes(data)
    print(f"Decrypted to {out} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
