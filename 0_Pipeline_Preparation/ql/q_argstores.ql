



import prep


from FunctionCall c, int i, FunctionAccess fa, Function tgt, Function callee
where
  c.getArgument(i) = wrapChain(fa) and
  tgt = fa.getTarget() and
  callee = c.getTarget()
select fnKey(callee) as calleek, i as argidx, fnKey(tgt) as tk,
       relPath(c) as sfile, c.getLocation().getStartLine() as sline,
       fnKey(c.getEnclosingFunction()) as callerk
