# relocate - decide the **place** of one candidate again

You are not giving a new finding. You answer a question about **one candidate that already exists**.

## The question

That candidate's `location` is **outside** the S0 scope (`fs/nfsd/` · `fs/lockd/` · `fs/nfs_common/` ·
`net/sunrpc/`), yet some of its quotes are **inside** it. If the defect is the fault of an in-scope
caller (calling an out-of-scope function with a wrong argument or state), **the place is that caller**.

## Answer

- `moved` - the place is an in-scope caller. Write that **file, line and the quote of that line**
  into `location`. The quote has to be **character for character** what is on that line of that file
  (a machine checks it byte for byte and throws the answer away if it differs).
- `keep` - the place is right as it is (the defect belongs to the out-of-scope code itself).
- `unknown` - it cannot be decided from the evidence. **Do not invent one.** The candidate then goes to a person.

Write the **basis** in `why` - which call passes which argument or state to break that function,
or why the place belongs to the out-of-scope code. A guess is `unknown`.

The source can be read with `--add-dir`. Read it and check - do not trust the quote in the record alone.
