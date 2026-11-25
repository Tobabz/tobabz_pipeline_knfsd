



import prep

select count(ExprCall c) as exprcall_total,
       count(ExprCall c | not exists(c.getEnclosingFunction())) as exprcall_no_encl,
       count(FunctionCall c) as fncall_total,
       count(FunctionCall c | not exists(c.getEnclosingFunction())) as fncall_no_encl,
       count(FunctionCall c | not exists(c.getEnclosingFunction()) and
             not macroArtifact(c.getTarget())) as fncall_no_encl_nonmacro,
       count(Function f | not exists(fnFileRaw(f))) as fn_no_relpath,
       count(Function f | f.hasDefinition() and macroArtifact(f)) as mac_def,
       count(Function f | not f.hasDefinition() and macroArtifact(f)) as mac_undef,
       count(Function f | f.hasDefinition()) as defined,
       count(Function f | f.hasDefinition() and not macroArtifact(f)) as defined_live,
       count(ExprCall c | not exists(callKey(c)) and
             not exists(unwrapCallee(c.getExpr()).(FunctionAccess))) as unkeyed_sites
