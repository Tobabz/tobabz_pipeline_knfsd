



import prep






from string kind, string fk, int idx, string key, string sfile, int sline
where
  exists(ExprCall c, Parameter p, Function f |
    unwrapDown(c.getExpr()).(VariableAccess).getTarget() = p and
    f = p.getFunction() and
    c.getEnclosingFunction() = f
  |
    kind = "call" and fk = fnKey(f) and idx = p.getIndex() and key = "" and
    sfile = relPath(c) and sline = c.getLocation().getStartLine()
  )
  or
  exists(Parameter p, Function f, VariableAccess va |
    va.getTarget() = p and
    f = p.getFunction() and
    va.getEnclosingFunction() = f and
    key = storedKey(va) and
    va.getType().getUnspecifiedType() instanceof FunctionPointerIshType
  |
    kind = "store" and fk = fnKey(f) and idx = p.getIndex() and
    sfile = relPath(va) and sline = va.getLocation().getStartLine()
  )
  or
  exists(Parameter p, Function f, VariableAccess va, FunctionCall c, int j |
    va.getTarget() = p and
    f = p.getFunction() and
    va.getEnclosingFunction() = f and
    c.getArgument(j) = wrapChain(va) and
    va.getType().getUnspecifiedType() instanceof FunctionPointerIshType
  |
    kind = "fwd" and fk = fnKey(f) and idx = p.getIndex() and
    key = fnKey(c.getTarget()) + "#" + j.toString() and
    sfile = relPath(c) and sline = c.getLocation().getStartLine()
  )
select kind, fk, idx, key, sfile, sline
