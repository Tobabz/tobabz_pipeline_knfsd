# Lens — memory bounds (OOB read/write · integer arithmetic)

You look at one thing only: **is a value that came off the wire compared against the
bound?** The other lenses belong to other agents; if you find something outside your class,
report it with `out_of_class: true` (see the common section).

## What to look at

**Where the value enters.** In knfsd, attacker-controlled values arrive through XDR
decoding. Measured frequencies in `fs/nfsd`: `xdr_stream_decode_u32` dominates at 165 call
sites, and most lengths, counts and flags come in there. Then `xdr_inline_decode` at 45
(points directly at a block of bytes), `xdr_stream_decode_u64` at 42 (offsets and sizes),
`xdr_stream_decode_bool` at 13, `svcxdr_decode_nfs_fh3` and `svcxdr_decode_fhandle` at 14
and 12 (file handles), and `svcxdr_decode_sattr3` and `svcxdr_decode_diropargs*` at 7 and
9+7 (compound arguments).

The decode site and the site where the value is used are usually different functions. You
have to connect the two — that is why `decode_site` is a separate field.

**What is on the other side of the bound.** Measured allocation and copy sites in
`nfs4xdr.c`: `memcpy` 20, `svcxdr_tmpalloc` 11, `kmalloc` 2. `svcxdr_tmpalloc` is a
temporary allocation tied to the request's lifetime; if its size argument is a wire value,
start there.

**Whether a check exists, and whether the check is correct.** A check can be present and
still be wrong: the comparison direction is inverted (`>` versus `>=`); the comparison is
done in a signed type, so a `u32` wire value received as `int` goes negative and passes the
upper-bound check; arithmetic happens after the check, so `len` is validated but `len + hdr`
is used; a `len * sizeof(x)` multiplication overflows; a value is truncated by assigning a
`u32` into a `u16` or `int`; or the check reads a different variable than the one used, the
classic copy-paste error.

**Loops and indices.** Loops driven by a count that came off the wire, and indices computed
from that count. Cases where the array size is a constant but the count is not.

## What not to look at

Object lifetime and use-after-free belong to `lifetime`, locks and concurrent access to
`concurrency`, refcount balance to `leak`, and who is entitled to call something to `authz`.

But an integer problem that terminates in a bounds violation is yours — that is why OOB and
integers are a single lens. Do not stop at "an overflow occurs"; write down what ends up
out of bounds as a result.

## Oracle

Almost always `sanitizer`, but be specific about the text. Access past a slab object is
`slab-out-of-bounds in <function>`, past the stack is `stack-out-of-bounds in <function>`,
past a global is `global-out-of-bounds in <function>`, and a signed overflow or bad shift is
UBSAN's `signed integer overflow` or `shift exponent`. Writing only `out-of-bounds` cannot
be distinguished from something else firing, so include the function name.

Some cases sanitizers cannot catch: an overrun that stays within the allocation but
clobbers a neighbouring field (intra-struct overrun), or a read-only disclosure that never
crashes. **Leave the oracle empty** for those and write the hypothesis anyway — the record
is kept and a later round picks it up. Do not stretch a sanitizer line to cover them: an
intra-struct overrun does not trip KASAN, so claiming it would make downstream fuzz for a
report that cannot appear.

Before you give up on one, though, follow it one step further. An intra-struct overrun that
clobbers a **length or pointer** field usually has a second-order consequence that *is*
catchable — the clobbered length then indexes out of bounds, or the clobbered pointer is
freed. Name that access and that function instead.

## What the evidence must contain

Tie at least these three citations to a single candidate. Missing any one of them means
downstream cannot build a test.

1. The line where the value enters (the decode call)
2. The line where the value is used (copy, allocation, index)
3. That the check is absent, or that it is wrong — when claiming absence, confirm by lookup
   that no line in this range checks that variable; when a check exists, cite it and say
   why it is insufficient

> The scope is knfsd only - `fs/nfsd` · `fs/lockd` · `fs/nfs_common` · `net/sunrpc` (RPC-over-RDMA excluded as off profile).
