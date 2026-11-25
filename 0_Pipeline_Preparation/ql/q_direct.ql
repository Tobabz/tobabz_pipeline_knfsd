



import prep

from FunctionCall c, Function caller, Function callee
where caller = c.getEnclosingFunction() and callee = c.getTarget()
select fnKey(caller) as ck, fnKey(callee) as ek,
       relPath(c) as sfile, c.getLocation().getStartLine() as sline
