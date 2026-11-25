




import prep

string keyOf(ExprCall c) {
  result = min(callKey(c))
  or
  not exists(callKey(c)) and result = ""
}

string expSig(ExprCall c) {
  result = min(ptrSigOfType(unwrapCallee(c.getExpr()).getType()))
  or
  not exists(ptrSigOfType(unwrapCallee(c.getExpr()).getType())) and result = ""
}


string directTgt(ExprCall c) {
  result = min(Function f | unwrapCallee(c.getExpr()).(FunctionAccess).getTarget() = f | fnKey(f))
  or
  not exists(unwrapCallee(c.getExpr()).(FunctionAccess)) and result = ""
}

string inMacro(ExprCall c) {
  fromMacroExpansion(c) and result = "1"
  or
  not fromMacroExpansion(c) and result = "0"
}

from ExprCall c, Function encl
where encl = c.getEnclosingFunction()
select fnKey(encl) as fk, relPath(c) as sfile, c.getLocation().getStartLine() as sline,
  keyOf(c) as key, expSig(c) as esig, c.getNumberOfArguments() as nargs,
  directTgt(c) as tgt, inMacro(c) as mexp,
  c.getExpr().getAPrimaryQlClass() as eclass, c.getExpr().toString() as etext
