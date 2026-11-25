# Lens — concurrency (races · locking discipline · broken atomicity)

You look at one thing only: **does it break when two requests arrive at once?**

## How locking works in knfsd

Measured frequencies in `fs/nfsd`: `cl_lock` leads at 144 call sites and protects a single
client's state — its stateid lists and sessions. Then `client_lock` (`nn->client_lock`) at
104, protecting the network namespace's client table; `fi_lock` at 98, protecting one
`nfs4_file`'s state — open stateids and delegations; `nfsd_mutex` at 87, protecting the nfsd
service as a whole (thread count, ports); `st_mutex` at 32, serializing a single stateid;
and `blocked_locks_lock` at 15, protecting pending NLM blocks.

The locks form three layers: namespace (`client_lock`) → client (`cl_lock`) → file
(`fi_lock`). Code that crosses layers in inverted order deadlocks; code that skips a layer
races.

## What to look at

**Whether a lock spans read-decide-write.** This is nfsd's characteristic defect shape: find
a stateid under `cl_lock`, drop the lock, then operate on that stateid. In between, another
request can close it.

**Fields read without the lock.** Whether another function writes the same field under a
lock while this one reads it unlocked. Look in the other direction too — whether this code
takes the lock while somewhere else does not. Finding that somewhere else means using the
lookup tool to see the field's other uses.

**Lock ordering.** If more than one path takes two locks, whether the order agrees.
`cl_lock` → `fi_lock` coexisting with `fi_lock` → `cl_lock` is a deadlock.

**Asynchronous paths.** Whether a workqueue, timer or callback touches the same state as the
request path: `laundromat` (lease expiry sweep), `nfsd4_cb_*` (callback completion),
filecache GC. The rows S0 tagged `async` and `stage_hint: Q6` are the candidates. The common
case is that the request path takes the lock and the workqueue side does not.

**Dropping the lock without taking a reference.** If an object found under a lock is left
unreferenced when the lock drops, that is also a lifetime problem — report it to `lifetime`
as well, with `out_of_class`.

**The serialization `st_mutex` assumes.** nfsd serializes OPEN and CLOSE on the same stateid
through `st_mutex`. Look for paths that break that assumption by changing state without
holding the mutex.

## What not to look at

Lengths and bounds belong to `memory`. Access to a freed object itself belongs to
`lifetime`, including objects freed after a lock drops. Refcount leaks belong to `leak`.
Authorization belongs to `authz`.

## Oracle — the race's *consequence* first

A race is not interesting because it is a race. It is interesting because of what it does.
So before you write `KCSAN:`, ask what the interleaving actually produces, and prefer the
oracle for **that**:

| what the interleaving produces | oracle |
|---|---|
| one path frees while another still holds the pointer | `KASAN: slab-use-after-free in <fn>` |
| the same object is released twice | `KASAN: double-free or invalid-free in <fn>` |
| a torn length, index or count is then used to read or write | `KASAN: slab-out-of-bounds in <fn>` |
| a torn counter underflows and is used as a size | `UBSAN: signed integer overflow` + the access it feeds |
| a list is traversed while another path unlinks from it | `KASAN: slab-use-after-free in <fn>` at the traversal |
| genuinely nothing but an inconsistent value being read | `KCSAN: data-race in <a> / <b>` |

Name the function that **touches the object after the window closes**, not the two racing
lines — that is what the sanitizer prints, and the sanitizer's text is what downstream
matches against.

The last row is the honest answer sometimes, and you should use it then. Check the
generated policy block above for whether `KCSAN:` is being run this round: when it is not,
that candidate is still recorded, and a later round picks it up — it simply produces no
result now. Do not relabel it as a KASAN oracle to get it moving. A wrong sanitizer claim
burns a harness, a reach measurement and a fuzzing budget.

When you write a `KASAN:` oracle for a race, the race is still the mechanism, so the
reproduction condition is unchanged: state what must arrive **together** (see below). A
use-after-free that only happens on a particular interleaving needs the interleaving.

Deadlocks and hangs produce no sanitizer report at all. Leave the oracle **empty** and
write the hypothesis — do not invent a sanitizer line for them.

Always state the reproduction condition. A race only fires when requests arrive together,
so put what must be sent concurrently into `impact` — "two clients issuing OPEN and CLOSE on
the same file simultaneously", for example. Without it, downstream tries a single request
and never triggers it.

## What the evidence must contain

1. Access A — the line that takes (or fails to take) the lock
2. Access B — the other line touching the same state; find it by lookup
3. That the two are not under the same lock — which lock is missing
4. The combination of requests that must be sent concurrently

> The scope is knfsd only - `fs/nfsd` · `fs/lockd` · `fs/nfs_common` · `net/sunrpc` (RPC-over-RDMA excluded as off profile).
