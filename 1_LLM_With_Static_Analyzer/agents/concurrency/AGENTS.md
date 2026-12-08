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

## Oracle — only races with a damaging consequence

Emit a concurrency candidate only when the interleaving can cause a memory error — use-after-free,
out-of-bounds access, or double free — or state corruption, such as writing the wrong object, lock,
or protocol state value. Statistical counters, debug values, and other races whose result does not
change behavior are not candidates.

Write `race_consequence` as one sentence naming exactly what is corrupted or which memory error
follows. The expected observation must be the kernel checker report for that consequence. Do not
submit a bare data race whose only effect is an inconsistent but harmless counter or diagnostic value.

When the consequence is use-after-free, double-free, or out-of-bounds, name the access function that
the checker reports. When the race corrupts a live object, lock, or state value, name that value and
the later operation that consumes it. Deadlocks, hangs, wrong response codes, and inconsistent
statistics without a checker-visible consequence are outside this pipeline.

Always state the reproduction condition: which remote requests must overlap and which shared object
they touch.

## What the evidence must contain

1. Access A — the line that takes (or fails to take) the lock
2. Access B — the other line touching the same state; find it by lookup
3. That the two are not under the same lock — which lock is missing
4. The combination of requests that must be sent concurrently

> The scope is knfsd only - `fs/nfsd` · `fs/lockd` · `fs/nfs_common` · `net/sunrpc` (RPC-over-RDMA excluded as off profile).
