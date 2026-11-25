




import prep







predicate fnPtrValued(Expr e) { e.getType().getUnspecifiedType() instanceof FunctionPointerIshType }

predicate copySite(string dst, string src, Expr site) {
  exists(AssignExpr ae |
    ae = site and
    fnPtrValued(ae) and
    dst = lvalKey(ae.getLValue()) and
    src = lvalKey(ae.getRValue())
  )
  or
  exists(Initializer init, Variable v |
    init.getDeclaration() = v and
    init.getExpr() = site and
    fnPtrValued(site) and
    dst = varKey(v) and
    src = lvalKey(site)
  )
  or
  exists(ClassAggregateLiteral cal, Field fld |
    cal.getAFieldExpr(fld) = site and
    fnPtrValued(site) and
    dst = fieldKey(fld) and
    src = lvalKey(site)
  )
  or
  exists(ArrayAggregateLiteral aal |
    aal.getAnElementExpr(_) = site and
    fnPtrValued(site) and
    dst = storedKey(site) and
    src = lvalKey(site)
  )
}

from string dst, string src, Expr site
where copySite(dst, src, site) and dst != src
select dst as dstk, src as srck, relPath(site) as sfile,
  site.getLocation().getStartLine() as sline
