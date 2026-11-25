



import prep

from FunctionAccess fa, Function tgt, string key
where tgt = fa.getTarget() and key = storedKey(fa)
select fnKey(tgt) as tk, key as k, relPath(fa) as sfile,
       fa.getLocation().getStartLine() as sline
