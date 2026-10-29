# Writes ../generated_vectors_tests.nv: ChaCha20-Poly1305, XChaCha20-Poly1305,
# the raw stream cipher and the one-shot Poly1305 over a fixed set of lengths,
# with expected values produced by the `cryptography` package (OpenSSL) and by
# the pure-Python HChaCha20 in rfc_check.py.  Run with `python3 -I generate.py`
# from this directory; the output is committed.
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rfc_check import *

def det(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label.encode() + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]

PT_LENS = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 300]
AAD_LENS = [0, 1, 15, 16, 17, 33]

def rows_aead():
    rows = []
    for i, n in enumerate(PT_LENS):
        a = AAD_LENS[i % len(AAD_LENS)]
        key, nonce = det(f"k{i}", 32), det(f"n{i}", 12)
        aad, pt = det(f"a{i}", a), det(f"p{i}", n)
        sealed = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
        rows.append((key, nonce, aad, pt, sealed))
    return rows

def rows_x():
    rows = []
    for i, n in enumerate(PT_LENS):
        a = AAD_LENS[(i + 3) % len(AAD_LENS)]
        key, nonce = det(f"xk{i}", 32), det(f"xn{i}", 24)
        aad, pt = det(f"xa{i}", a), det(f"xp{i}", n)
        rows.append((key, nonce, aad, pt, xseal(key, nonce, aad, pt), hchacha20(key, nonce[:16])))
    return rows

def rows_stream():
    rows = []
    for i, (c, n) in enumerate([(0, 1), (0, 64), (5, 100), (1, 129), (0xFFFFFFFE, 128), (0x7FFFFFFF, 65)]):
        key, nonce = det(f"sk{i}", 32), det(f"sn{i}", 12)
        pt = det(f"sp{i}", n)
        ks = stream(key, nonce, c, n)
        rows.append((key, nonce, c, pt, bytes(a ^ b for a, b in zip(pt, ks))))
    return rows

def rows_mac():
    rows = []
    for n in list(range(0, 36)) + [47, 48, 49, 64, 100]:
        key = det(f"mk{n}", 32)
        msg = det(f"mm{n}", n)
        rows.append((key, msg, poly(key, msg)))
    return rows

def q(b): return '"' + b.hex() + '"'

def emit():
    L = []
    w = L.append
    w("// generated_vectors_tests.nv — expected values produced by vectors/generate.py.")
    w("//")
    w("// Do not edit by hand: run `python3 -I generate.py` in tests/vectors.  The")
    w("// ChaCha20-Poly1305, stream-cipher and Poly1305 values come from the")
    w("// `cryptography` package (OpenSSL); the XChaCha20 values come from a")
    w("// pure-Python HChaCha20 checked against draft-irtf-cfrg-xchacha section 2.2.1,")
    w("// feeding the same OpenSSL AEAD.")
    w("")
    w("use std.bytes")
    w("use std.test")
    w("use cc20bytes")
    w("use cc20aead")
    w("use cc20x")
    w("")
    w("fn hex(s: Str) -> Bytes")
    w("    bytes.from_hex(s) ?? bytes.zeros(0)")
    w("")
    w("// key, nonce, additional data, plaintext, sealed (ciphertext and tag).")
    w("fn aead_rows() -> [[Str]]")
    w("    [")
    for r in rows_aead():
        w("        [" + ", ".join(q(x) for x in r) + "],")
    w("    ]")
    w("")
    w("// key, 24-byte nonce, additional data, plaintext, sealed, HChaCha20 subkey.")
    w("fn xaead_rows() -> [[Str]]")
    w("    [")
    for r in rows_x():
        w("        [" + ", ".join(q(x) for x in r) + "],")
    w("    ]")
    w("")
    w("// key, nonce, counter, plaintext, ciphertext.")
    w("fn stream_rows() -> [[Str]]")
    w("    [")
    for r in rows_stream():
        w("        [" + ", ".join([q(r[0]), q(r[1]), '"%d"' % r[2], q(r[3]), q(r[4])]) + "],")
    w("    ]")
    w("")
    w("// key, message, tag.")
    w("fn mac_rows() -> [[Str]]")
    w("    [")
    for r in rows_mac():
        w("        [" + ", ".join(q(x) for x in r) + "],")
    w("    ]")
    w("")
    w('''@test
fn test_seal_matches_openssl_across_lengths() [io]
    for r in aead_rows()
        let pt = hex(r[3])
        test.case("plaintext of ${bytes.len(pt)} bytes, additional data of ${bytes.len(hex(r[2]))}")
        var c = bytes.cursor_le(bytes.zeros(cc20aead.seal_len(bytes.len(pt))))
        match cc20aead.seal(hex(r[0]), hex(r[1]), hex(r[2]), pt, var c)
            Ok(n) =>
                test.assert_eq(n, bytes.len(hex(r[4])))
                test.assert_eq_str(bytes.to_hex(c.finish()), r[4])
            Err(_) => test.fail("seal refused a correct call")

@test
fn test_open_matches_openssl_across_lengths() [io]
    for r in aead_rows()
        let pt = hex(r[3])
        test.case("plaintext of ${bytes.len(pt)} bytes")
        var c = bytes.cursor_le(bytes.zeros(bytes.len(pt)))
        match cc20aead.open(hex(r[0]), hex(r[1]), hex(r[2]), hex(r[4]), var c)
            Ok(n) =>
                test.assert_eq(n, bytes.len(pt))
                test.assert_eq_str(bytes.to_hex(c.finish()), r[3])
            Err(_) => test.fail("open refused a sealed message")

@test
fn test_xseal_and_xopen_match_the_reference_across_lengths() [io]
    for r in xaead_rows()
        let pt = hex(r[3])
        test.case("plaintext of ${bytes.len(pt)} bytes, 24-byte nonce")
        test.assert_eq_str(bytes.to_hex(cc20x.subkey(hex(r[0]), hex(r[1]), bytes.zeros(32))), r[5])
        var c = bytes.cursor_le(bytes.zeros(cc20aead.seal_len(bytes.len(pt))))
        match cc20x.xseal(hex(r[0]), hex(r[1]), hex(r[2]), pt, var c)
            Ok(_) => test.assert_eq_str(bytes.to_hex(c.finish()), r[4])
            Err(_) => test.fail("xseal refused a correct call")
        var d = bytes.cursor_le(bytes.zeros(bytes.len(pt)))
        match cc20x.xopen(hex(r[0]), hex(r[1]), hex(r[2]), hex(r[4]), var d)
            Ok(_) => test.assert_eq_str(bytes.to_hex(d.finish()), r[3])
            Err(_) => test.fail("xopen refused a sealed message")

@test
fn test_the_stream_cipher_matches_openssl_at_chosen_counters() [io]
    for r in stream_rows()
        let src = hex(r[3])
        let counter = str.to_int(r[2]) ?? 0
        test.case("counter ${counter}, ${bytes.len(src)} bytes")
        var c = bytes.cursor_le(bytes.zeros(bytes.len(src)))
        let st = cc20bytes.state_from(hex(r[0]), hex(r[1]), counter)
        match cc20aead.apply_into(st, src, var c)
            Ok(_) => test.assert_eq_str(bytes.to_hex(c.finish()), r[4])
            Err(_) => test.fail("apply_into refused a correct call")

@test
fn test_the_one_shot_mac_matches_openssl_across_lengths() [io]
    for r in mac_rows()
        let msg = hex(r[1])
        test.case("message of ${bytes.len(msg)} bytes")
        test.assert_eq_str(bytes.to_hex(cc20bytes.mac_into(hex(r[0]), msg, bytes.zeros(16))), r[2])''')
    return "\n".join(L) + "\n"

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generated_vectors_tests.nv")
    open(out, "w").write(emit())
    print("wrote", os.path.normpath(out))
