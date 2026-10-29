# Cross-checks the RFC 8439 and draft-irtf-cfrg-xchacha vectors that the
# hand-written suites quote against the `cryptography` package, and prints
# the values the suites embed.  Run with `python3 -I rfc_check.py`.
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305

def stream(key, nonce12, counter, n):
    c = Cipher(algorithms.ChaCha20(key, struct.pack("<I", counter) + nonce12), mode=None).encryptor()
    return c.update(b"\0" * n)

def rotl(x, n): return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)

def rounds(s):
    for _ in range(10):
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)

def hchacha20(key, nonce16):
    s = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    rounds(s)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))

def xseal(key, nonce24, aad, pt):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\0\0\0\0" + nonce24[16:], pt, aad)

def poly(key, msg):
    return Poly1305.generate_tag(key, msg)

if __name__ == "__main__":
    key = bytes(range(32))
    # RFC 8439 2.3.2
    blk = stream(key, bytes.fromhex("000000090000004a00000000"), 1, 64)
    assert blk.hex() == "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", blk.hex()
    # 2.5.2
    k = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert poly(k, b"Cryptographic Forum Research Group").hex() == "a8061dc1305136c6c22b8baf0c0127a9"
    # 2.6.2
    k2 = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    assert stream(k2, bytes.fromhex("000000000001020304050607"), 0, 32).hex() == "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646"
    # 2.8.2
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    out = ChaCha20Poly1305(k2).encrypt(bytes.fromhex("070000004041424344454647"), pt, bytes.fromhex("50515253c0c1c2c3c4c5c6c7"))
    assert out[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691", out[-16:].hex()
    assert out[:8].hex() == "d31a8d34648e60db"
    # xchacha draft 2.2.1
    sub = hchacha20(key, bytes.fromhex("000000090000004a0000000031415927"))
    assert sub.hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", sub.hex()
    # draft A.3.1
    x = xseal(k2, bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657"), bytes.fromhex("50515253c0c1c2c3c4c5c6c7"), pt)
    assert x[-16:].hex() == "c0875924c1c7987947deafd8780acf49", x[-16:].hex()
    assert x[:8].hex() == "bd6d179d3e83d43b", x[:8].hex()
    print("all quoted vectors agree with the reference implementations")
