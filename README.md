# chacha20-nv

ChaCha20 is a stream cipher and Poly1305 is a one-time message authenticator.
Together they form the authenticated encryption scheme specified in
[RFC 8439](https://www.rfc-editor.org/rfc/rfc8439). This package brings both to
novo-lang, along with XChaCha20-Poly1305, the variant with a 192-bit nonce
described in
[draft-irtf-cfrg-xchacha](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/).

## What ChaCha20-Poly1305 is

A *stream cipher* turns a key and a nonce into a long pseudorandom byte string,
the *keystream*, and encrypts by XOR-ing the plaintext with it. Decryption is
the same operation. ChaCha20 produces its keystream 64 bytes at a time by
running twenty rounds of addition, XOR and rotation over sixteen 32-bit words.

A *message authentication code* is a short value that proves a message was not
altered. Poly1305 is a *one-time* authenticator: its key must never be reused,
so RFC 8439 derives a fresh one from the cipher's own keystream for each
message. The arithmetic is modulo the prime 2¹³⁰ − 5.

*Authenticated encryption with associated data* (AEAD) combines the two in one
operation. It encrypts the plaintext, authenticates the ciphertext together with
some additional data that travels in the clear, and appends a 16-byte tag.
Decryption checks the tag first and returns nothing if it does not match.

| Value | ChaCha20-Poly1305 | XChaCha20-Poly1305 |
| --- | --- | --- |
| Key | 32 bytes | 32 bytes |
| Nonce | 12 bytes | 24 bytes |
| Tag | 16 bytes | 16 bytes |
| Block | 64 bytes | 64 bytes |
| Rounds | 20 | 20 |
| Longest message under one key and nonce | 274877906880 bytes (2³⁸ − 64) | the same |

ChaCha20 has no substitution table and no data-dependent array index anywhere in
its round function, which makes it the cipher to reach for on a processor with
no AES instructions: a microcontroller, a hardware wallet, a RISC-V core in a
sensor, and equally a server that would rather have one cipher whose timing does
not depend on a cache.

## Install

```
novo pkg add chacha20-nv
```

## Example

```novo
use std.bytes
use cc20aead

fn protect(key: Bytes, nonce: Bytes, aad: Bytes, plaintext: Bytes) -> Result<Bytes, Cc20Error>
    var out = bytes.cursor_le(bytes.zeros(cc20aead.seal_len(bytes.len(plaintext))))
    let n = cc20aead.seal(key, nonce, aad, plaintext, var out)!
    Ok(bytes.slice(out.finish(), 0, n))
```

`seal_len` gives the exact size the output needs, the caller owns the buffer,
and the tag is the last sixteen bytes of what comes back. `open` takes those
bytes, the same key, nonce and additional data, and writes the plaintext.

Build and test with:

```
novo pkg build
novo test
```

## What the package contains

| Module | Contents | Builds for a microcontroller |
| --- | --- | --- |
| `chacha20` | The cipher at the lowest level: the sixteen-word state, the quarter round, the double round, the block function and HChaCha20. | yes |
| `poly1305` | The authenticator at the lowest level, and the AEAD framing steps of RFC 8439 section 2.8. | yes |
| `cc20bytes` | The boundary between `Bytes` and words: the width checks, the constructors, and the functions that write a block or a chunk into a cursor. | no |
| `cc20aead` | ChaCha20-Poly1305 over buffers: `seal`, `open`, the keystream functions, and the sizing helpers `seal_len` and `open_len`. | no |
| `cc20x` | XChaCha20-Poly1305 over buffers: `xseal`, `xopen`, the subkey step and the 24-byte nonce check. | no |
| `cc20err` | The error type `Cc20Error`, its message, and the two questions `describe` and `is_authentication_failure`. | no |

## How to choose an entry point

**Most programs call `cc20x.xseal` and `cc20x.xopen`**, the 24-byte-nonce form.
See "The rules a user needs" for why the nonce width matters.

**Call `cc20aead.seal` and `cc20aead.open`** when a protocol specifies the
12-byte nonce of RFC 8439, and you have a counter that cannot repeat.

**Call `cc20aead.apply_into` and `cc20aead.advance`** to encrypt or decrypt in
pieces. `apply_into` answers how many bytes it wrote; `advance` moves the
keystream position by that many bytes and hands back the new state.

```novo
fn step(st: Cc20State, chunk: Bytes, var dst: Cursor) -> Result<Cc20State, Cc20Error>
    let n = cc20aead.apply_into(st, chunk, var dst)!   // bytes written
    Ok(cc20aead.advance(st, n))                        // where the keystream is now
```

The two facts a streaming cipher has to keep straight, how much went out and
where the keystream is, are two values on two lines. Because `advance` is a
separate function, a caller can also move the state without producing output,
which is what seeking into the middle of an encrypted file needs.
`chacha20.with_counter(st, k)` starts at block `k` of the keystream with nothing
before it computed.

`advance` rounds the byte count up to whole blocks, because a partial block
consumed a whole block of keystream and the next call must not reuse it.

**Firmware calls `chacha20` and `poly1305` directly.** See "Running on a
microcontroller".

## The rules a user needs

1. **A nonce must never repeat under one key.** A repeat destroys
   ChaCha20-Poly1305 completely rather than weakening it. Two ciphertexts under
   the same nonce XOR to the XOR of their plaintexts, and because the Poly1305
   key is derived from the key *and* the nonce, two tags under a repeated nonce
   leak the authentication key itself. After that anything can be forged.
2. **Do not pick a 12-byte nonce at random.** 96 bits is too few: the chance of
   a collision becomes real at about 2⁴⁸ messages, which a busy service reaches.
   Either keep a counter that survives restarts, replicas and restored backups,
   or use the 24-byte nonce, where the same bound is 2⁹⁶ and nothing reaches it.
3. **This package cannot choose a nonce for you.** It draws no randomness and
   keeps no counter. The key, the nonce and the block counter all arrive as
   arguments.
4. **At most 274877906880 bytes, which is 2³⁸ − 64 or 256 GiB less one block,
   may be encrypted under one key and nonce.** Past that the block counter wraps
   and the keystream repeats. `apply_into` refuses with
   `Cc20MessageTooLong(got, limit)` before it writes anything, which is why
   `advance` cannot fail. A caller with more data than that needs a second
   nonce.
5. **A failed `open` says nothing but `Cc20TagMismatch`, and writes nothing to
   the caller's buffer.** No partial plaintext is produced and no detail about
   where the mismatch was is reported.
6. **Size the output buffer with `seal_len` or `open_len` first.** A buffer with
   fewer bytes left than the call needs is `Cc20OutputTooSmall(want, have)`.
   `open` on fewer than 16 bytes is `Cc20CiphertextTooShort(got, want)`, since
   there is not even a tag there. Every refusal happens before the first byte is
   written.
7. **The width checks are separate functions.** `cc20bytes.check_key`,
   `cc20bytes.check_nonce` and `cc20x.check_xnonce` each answer `?Cc20Error`.
   `seal`, `open`, `xseal` and `xopen` perform them. The constructors
   `cc20bytes.state_from`, `cc20bytes.poly_from` and `cc20x.xstate` do not
   refuse: they zero-extend a short key or nonce and ignore the excess of a long
   one.
8. **The functions that fill a buffer answer a copy.** `cc20bytes.mac_into`,
   `cc20aead.poly_key_for`, `cc20aead.mac_aead` and `cc20x.subkey` take an `out`
   buffer and answer a copy of it with the result at offset 0. `out` itself is
   not modified, and an `out` shorter than the result is extended with zero
   bytes.
9. **A Poly1305 state holds no partial block.** `poly1305.absorb` takes whole
   sixteen-byte blocks. The last partial block of a message goes to
   `poly1305.absorb_last` with its length. In the AEAD construction the last
   partial block of the additional data and of the ciphertext is padded with
   zero bytes and absorbed with `absorb`, which is what `cc20aead.mac_aead`
   does.

`Cc20State` is a plain value struct: sixteen words in the caller's own stack
frame, with no heap cell and no reference count. The language does not admit
such a struct as a `Result` payload, so `apply_into` cannot hand back the
advanced state, and `advance` takes its place.

## Running on a microcontroller

novo-lang lets a package state which of its modules run on a device with no heap
allocator, and the registry checks that claim by compiling a probe program for a
Cortex-M4. Here the claim covers `chacha20` and `poly1305`.

Those two modules take no `Bytes`, no `Str` and no list. A cipher state is
`[Int; 16]` inside a plain value struct, a Poly1305 state is fourteen words
inside one, and every function between them is word algebra. A cipher state is
64 bytes of stack and the authenticator is 112, with the heap untouched.
`tests/embedded_probe.nv` builds them for the device, so the claim is built
rather than asserted.

The other four modules speak `Bytes`, `Cursor` or an error enum that carries
numbers, and these need a heap. The package's manifest names them as its host
modules, so the registry shows the microcontroller tier for `chacha20` and
`poly1305` only. A device that wants the whole AEAD drives it from those two:
the Poly1305 key is the first 32 bytes of `chacha20.block` at counter 0, and the
framing of RFC 8439 section 2.8 is `poly1305.absorb` over zero-padded blocks and
then `poly1305.absorb_lengths`.

## Timing behaviour

The limits of each claim are stated here exactly. They describe the source. The
compiler makes no promise about the machine code, and nothing here has been
measured on a target.

**Constant time with respect to the key and the message, by construction.**
`chacha20.block`, `quarter_round`, `double_round` and `hchacha20` use addition,
XOR and rotation by constant amounts. No branch depends on a key bit, no table
is consulted and no array is indexed by secret data. `poly1305.absorb`,
`absorb_last`, `absorb_lengths` and `tag` use multiplication, addition and carry
over 26-bit limbs. The final reduction modulo 2¹³⁰ − 5 selects between two
values with a mask built from the sign of their difference, not with a branch.

**What the claim assumes.** The 64-bit multiplications in Poly1305 take the same
time whatever their operands on the processors this package is written for. A
core whose multiplier is variable-time leaks through `absorb`. The same applies
to a compiler that turns the mask select into a branch.

**Tag comparison.** `cc20aead.tag_matches` is crypto-nv's `digest.ct_eq`: it
folds every byte difference with OR and tests the result once. `poly1305.chunk_eq`
does the same over four words. Buffers of different lengths answer `false` at
once, and a length is not a secret here.

**Not constant time, and why that is acceptable.**

| Operation | Depends on | Why it is not a secret |
| --- | --- | --- |
| Every `seal`, `open`, `apply_into` and `mac_*` call | the message length | the length of a ciphertext is visible to anyone who can see it |
| `poly1305.absorb_last` | `n`, the length of the last block | the same length |
| `poly1305.absorb_pad` | `n` | a padding length derived from a message length |
| `chacha20.state_word`, `block_word`, `block_byte`, `chunk_word`, `chunk_byte` | the index argument | the caller chooses the index, and nothing here passes a secret as one |
| The refusals of `seal` and `open` (width, size) | the lengths of the arguments | lengths again |
| `open` | whether the tag matched | the single bit a caller may learn; the tag is compared before any plaintext is produced |

**Buffers are not zeroed after use.** A `Bytes` belongs to the caller, who
decides its lifetime. A value state lives in a stack frame the compiler owns,
and there is no portable way to promise that frame is scrubbed.

## What is not included

- **ChaCha8 and ChaCha12.** RFC 8439 specifies twenty rounds.
- **The original ChaCha20 with a 64-bit nonce** from the 2008 paper.
- **Salsa20**, the same author's earlier design.
- **Key derivation.** That is a hash-based key derivation function's job.
- **A random number generator or a nonce counter.** See rule 3.
- **Buffer zeroing.** See "Timing behaviour".

## Related packages

- [crypto-nv](https://novo-lang.org/packages/crypto-nv) supplies `digest.ct_eq`,
  the constant-time byte comparison that `cc20aead.open` uses to check a tag.
  Nothing else is taken from it.
- Authenticated encryption in a file format, a token or a pairing protocol is
  built over `seal`, `open`, `xseal` and `xopen`; each of those formats chooses
  its own nonce discipline.

## Test vectors

RFC 8439 is the reference, section by section, so a failing assertion names the
paragraph the implementation disagrees with: section 2.1.1's quarter round,
section 2.3.2's block function, section 2.4.2's encryption, section 2.5.2's MAC,
section 2.6.2's one-time key and section 2.8.2's AEAD, and appendix A.1 (block
function), A.3 (Poly1305, including the vectors that exercise the final
reduction). XChaCha20's vectors are draft-irtf-cfrg-xchacha section 2.2.1
(HChaCha20) and appendix A.3.1 (the AEAD).

`tests/generated_vectors_tests.nv` holds vectors produced by
`tests/vectors/generate.py`: ChaCha20-Poly1305 over plaintext lengths from 0 to
300 bytes and additional data from 0 to 33 bytes, XChaCha20-Poly1305 over the
same lengths, the raw cipher at chosen counters up to 2³² − 2, and Poly1305 over
messages of 0 to 100 bytes. The values come from the `cryptography` Python
package (OpenSSL) and, for the HChaCha20 step, a short pure-Python
implementation checked against the draft's own vector. `tests/vectors/rfc_check.py`
re-derives the vectors quoted in the other test files.

XChaCha20 is an Internet-Draft rather than an RFC. It is deployed unchanged in
libsodium, age and PASETO v4.

## Licence

Apache-2.0.
