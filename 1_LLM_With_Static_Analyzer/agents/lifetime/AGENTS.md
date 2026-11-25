# Lens — lifetime (use-after-free · double-free · access after release)

You look at one thing only: **is the object used only while it is alive?**

## How lifetime works in knfsd

nfsd state objects are refcounted, and each has a designated release function. Measured
frequencies in `fs/nfsd`: `nfs4_put_stid` leads at 68 call sites and releases the stateid
(`nfs4_stid`) behind OPEN, LOCK and DELEG state. Then `nfsd_file_put` at 52 (the filecache
entry, `nfsd_file`), `put_nfs4_file` at 11 (`nfs4_file`), `nfs4_put_copy` at 10 (async COPY
state), `expire_client` at 9 (the whole client), `put_client_renew` at 3 (a client
reference), and `nfsd4_cb_release` at 2 (a callback job).

`nfs4state.c` holds 51 refcount operations, which makes that file the main stage for
lifetime defects.

## What to look at

**Whether get and put are balanced**, on every path, and especially on error paths. A path
that hits `nfs4_put_stid` twice, or one that never hits it at all.

**Access after release.** Whether the pointer is read again after `put`. Whether the object
is released before being unlinked. The order of `list_del` and `put`.

**Use without taking a reference.** An object found under a lock and then used outside it —
the moment the lock drops, another CPU can free it. nfsd's pattern is to find the object
under `cl_lock` or `fi_lock`, raise the reference, then drop the lock. Dropping the lock
without having raised the reference is a defect.

**Via callbacks, workqueues and timers.** A job queued while the caller frees the object
that job references. When `fact.path` shows `nfsd4_cb_*`, `laundromat` or a workqueue, look
here; the rows S0 tagged `async` are the candidates.

**Objects with more than one release function.** Where one path calls `nfs4_put_stid` and
another calls `kfree` directly: if either side ignores the refcount, that is a double-free.

**The grace period and client expiry.** Whether another path uses a client's stateid while
`expire_client` runs against it. S0 measured this: the 90-second lease expiry sweep runs in
the background.

## What not to look at

Lengths and bounds belong to `memory`. The correctness of the locking itself — deadlock and
races — belongs to `concurrency`, but using an object that was freed after the lock dropped
is yours. A refcount that *leaks*, so memory accumulates because nothing releases it,
belongs to `leak` — yours is the releasing-too-much side.

## Oracle

Use after release is `sanitizer` with `KASAN: slab-use-after-free in <function>`; a double
free is `KASAN: double-free or invalid-free in <function>`. **Keep the `KASAN:` prefix** —
it is what selects the kernel downstream runs on, and a bare `use-after-free in <fn>`
cannot be routed (`common.md`). Check the generated policy block above for the prefixes
being run this round.

If the premature release is reached only through an interleaving, it is still yours and the
oracle is still the KASAN line — put the interleaving in `impact`. `concurrency` owns the
race as a *mechanism*; the use-after-free as a *consequence* is this lens.

Reproduction usually carries preconditions — two clients, or waiting out a lease, or a
callback. Put those conditions in `impact` and `attacker_input`, not in `target_value`:
"after a second client OPENs the same file to trigger delegation recall", for example. S0
confirmed this by measurement — with a single client, NFSv4 locks are not visible on the
server at all.

## What the evidence must contain

1. The line that acquires the reference (or the fact that none is acquired)
2. The line that releases it
3. The line that uses it after release, or the second release
4. If the paths diverge, which branch gets there

> The scope is knfsd only - `fs/nfsd` · `fs/lockd` · `fs/nfs_common` · `net/sunrpc` (RPC-over-RDMA excluded as off profile).
