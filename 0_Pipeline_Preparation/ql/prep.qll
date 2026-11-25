



import cpp



predicate locContains(Location outer, Location inner) {
  outer.getFile() = inner.getFile() and
  (
    outer.getStartLine() < inner.getStartLine()
    or
    outer.getStartLine() = inner.getStartLine() and
    outer.getStartColumn() <= inner.getStartColumn()
  ) and
  (
    outer.getEndLine() > inner.getEndLine()
    or
    outer.getEndLine() = inner.getEndLine() and outer.getEndColumn() >= inner.getEndColumn()
  )
}









predicate macroArtifact(Function f) {
  exists(FunctionDeclarationEntry de, MacroInvocation mi |
    de = f.getADeclarationEntry() and
    (de.isDefinition() or not f.hasDefinition()) and
    not exists(mi.getParentInvocation()) and
    locContains(mi.getLocation(), de.getLocation())
  )
}


string macroArtifactMacro(Function f) {
  exists(FunctionDeclarationEntry de, MacroInvocation mi |
    de = f.getADeclarationEntry() and
    (de.isDefinition() or not f.hasDefinition()) and
    not exists(mi.getParentInvocation()) and
    locContains(mi.getLocation(), de.getLocation()) and
    result = mi.getMacroName()
  )
}




int fnStartLine(Function f) {
  result =
    min(FunctionDeclarationEntry de |
      de = f.getADeclarationEntry() and de.isDefinition()
    |
      de.getLocation().getStartLine()
    )
}

int fnEndLine(Function f) {
  result = max(BlockStmt b | b = f.getBlock() | b.getLocation().getEndLine())
}

string relPath(Element e) { result = e.getFile().getRelativePath() }


string fnFileRaw(Function f) {
  f.hasDefinition() and result = min(BlockStmt b | b = f.getBlock() | relPath(b))
  or
  not f.hasDefinition() and result = min(string p | p = relPath(f) | p)
}

string fnFile(Function f) {
  result = fnFileRaw(f)
  or
  not exists(fnFileRaw(f)) and result = "(builtin)"
}


string fnKey(Function f) { result = f.getName() + "@" + fnFile(f) }



string typeStr(Type t) {
  result = t.getUnspecifiedType().toString()
  or
  not exists(t.getUnspecifiedType()) and result = t.toString()
}

string fnRet(Function f) { result = typeStr(f.getType()) }

string fnParams(Function f) {
  result =
    concat(int i, Parameter p |
      p = f.getParameter(i)
    |
      typeStr(p.getType()), "|" order by i
    )
}



predicate isWrapper(Element e) {
  e instanceof Conversion or
  e instanceof ParenthesisExpr or
  e instanceof AddressOfExpr
}


Expr wrapChain(Expr e) {
  result = e
  or
  exists(Expr w | w = wrapChain(e) and isWrapper(w.getParent()) | result = w.getParent())
}







Expr unwrapCallee(Expr e) {
  result = e and
  not e instanceof Conversion and
  not e instanceof ParenthesisExpr and
  not e instanceof PointerDereferenceExpr and
  not e instanceof AddressOfExpr and
  not e instanceof StmtExpr
  or
  result = unwrapCallee(e.(Conversion).getExpr())
  or
  result = unwrapCallee(e.(ParenthesisExpr).getExpr())
  or
  result = unwrapCallee(e.(PointerDereferenceExpr).getOperand())
  or
  result = unwrapCallee(e.(AddressOfExpr).getOperand())
  or
  result = unwrapCallee(e.(StmtExpr).getResultExpr())
}


predicate fromMacroExpansion(Expr e) {
  exists(MacroInvocation mi | mi.getAnExpandedElement() = e)
}


Expr unwrapDown(Expr e) {
  result = e and
  not e instanceof Conversion and
  not e instanceof ParenthesisExpr and
  not e instanceof PointerDereferenceExpr
  or
  result = unwrapDown(e.(Conversion).getExpr())
  or
  result = unwrapDown(e.(ParenthesisExpr).getExpr())
  or
  result = unwrapDown(e.(PointerDereferenceExpr).getOperand())
}



predicate anonType(Type t) {
  not exists(string n | n = t.getName() and n != "" and n != "(unnamed class/struct/union)")
}

string typePos(Type t) {
  result = "anon@" + min(string p | p = relPath(t) | p) + ":" +
      min(int l | l = t.getLocation().getStartLine() | l).toString()
}

string declTypeName(Field f) {
  exists(Type t | t = f.getDeclaringType() |
    not anonType(t) and result = t.getName()
    or
    anonType(t) and result = typePos(t)
  )
}

string fieldKey(Field f) { result = "field:" + declTypeName(f) + "." + f.getName() }

string varKey(Variable v) {
  exists(Parameter p, Function f, int i |
    p = v and f = p.getFunction() and i = p.getIndex()
  |
    result = "param:" + fnKey(f) + ":" + i
  )
  or
  v instanceof GlobalOrNamespaceVariable and
  result = "gvar:" + v.getName() + "@" + relPath(v)
  or
  exists(LocalVariable lv, Function f |
    lv = v and f = lv.getFunction()
  |
    result = "lvar:" + fnKey(f) + ":" + lv.getName()
  )
}


string storedKey(Expr e) {
  exists(ClassAggregateLiteral cal, Field fld |
    cal.getAFieldExpr(fld) = wrapChain(e)
  |
    result = fieldKey(fld)
  )
  or
  exists(ArrayAggregateLiteral aal |
    aal.getAnElementExpr(_) = wrapChain(e)
  |
    result = storedKey(aal)
  )
  or
  exists(Initializer init, Variable v |
    init.getExpr() = wrapChain(e) and init.getDeclaration() = v
  |
    result = varKey(v)
  )
  or
  exists(AssignExpr ae |
    ae.getRValue() = wrapChain(e)
  |
    result = lvalKey(ae.getLValue())
  )
}








Expr unwrapLval(Expr e) {
  result = e and
  not e instanceof Conversion and
  not e instanceof ParenthesisExpr and
  not e instanceof PointerDereferenceExpr and
  not e instanceof AddressOfExpr
  or
  result = unwrapLval(e.(Conversion).getExpr())
  or
  result = unwrapLval(e.(ParenthesisExpr).getExpr())
  or
  result = unwrapLval(e.(PointerDereferenceExpr).getOperand())
  or
  result = unwrapLval(e.(AddressOfExpr).getOperand())
}


string lvalKey(Expr lhs) {
  exists(Field fld | unwrapLval(lhs).(FieldAccess).getTarget() = fld | result = fieldKey(fld))
  or
  exists(Variable v |
    unwrapLval(lhs).(VariableAccess).getTarget() = v
  |
    result = varKey(v)
  )
  or
  exists(ArrayExpr ae, Field fld |
    unwrapLval(lhs) = ae and unwrapLval(ae.getArrayBase()).(FieldAccess).getTarget() = fld
  |
    result = fieldKey(fld)
  )
  or
  exists(ArrayExpr ae, Variable v |
    unwrapLval(lhs) = ae and
    unwrapLval(ae.getArrayBase()).(VariableAccess).getTarget() = v
  |
    result = varKey(v)
  )
}


string callKey(ExprCall c) {
  exists(Field fld | unwrapCallee(c.getExpr()).(FieldAccess).getTarget() = fld |
    result = fieldKey(fld)
  )
  or
  exists(Variable v |
    unwrapCallee(c.getExpr()).(VariableAccess).getTarget() = v
  |
    result = varKey(v)
  )
  or
  exists(ArrayExpr ae, Field fld |
    unwrapCallee(c.getExpr()) = ae and
    unwrapDown(ae.getArrayBase()).(FieldAccess).getTarget() = fld
  |
    result = fieldKey(fld)
  )
  or
  exists(ArrayExpr ae, Variable v |
    unwrapCallee(c.getExpr()) = ae and
    unwrapDown(ae.getArrayBase()).(VariableAccess).getTarget() = v
  |
    result = varKey(v)
  )
}


string ptrSigOfType(Type t) {
  exists(FunctionPointerIshType fp |
    fp = t.getUnspecifiedType() and
    result =
      typeStr(fp.getReturnType()) + "(" +
        concat(int i |
          i in [0 .. fp.getNumberOfParameters() - 1]
        |
          typeStr(fp.getParameterType(i)), "|" order by i
        ) + ")"
  )
}
