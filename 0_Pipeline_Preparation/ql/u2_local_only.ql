


















import cpp
predicate allocCall(FunctionCall c) {
  c.getTarget().getName().regexpMatch(
    ".*(kmalloc|kzalloc|kcalloc|kvmalloc|kvzalloc|kvcalloc|vmalloc|vzalloc|krealloc|" +
    "kmemdup|kstrdup|kstrndup|kasprintf|kvasprintf|memdup_user|" +
    "kmem_cache_alloc|kmem_cache_zalloc|mempool_alloc|alloc_page|__get_free_page|" +
    "alloc_skb|alloc_percpu).*")
}
predicate inScope(Function f) {
  f.getFile().getRelativePath().regexpMatch("(fs/nfsd|fs/lockd|fs/nfs_common|fs/exportfs|net/sunrpc)/.*")
}
predicate nullTest(Expr e) {
  e instanceof NotExpr or exists(EQExpr eq | eq = e and eq.getAnOperand() instanceof NullValue)
}
predicate allocPrecedes(IfStmt ifs) {
  exists(BlockStmt b, int i, Stmt s, FunctionCall alloc |
    b.getStmt(i) = s and b.getStmt(i + 1) = ifs and
    allocCall(alloc) and alloc.getEnclosingStmt().getParentStmt*() = s)
}
predicate failBranch(Stmt br) {
  exists(IfStmt i | br = i.getThen() and inScope(i.getEnclosingFunction()) and
    nullTest(i.getCondition()) and allocPrecedes(i))
}
predicate inFail(FunctionCall c) {
  exists(Stmt br | failBranch(br) and c.getEnclosingStmt().getParentStmt*() = br)
}
from Function callee, int total, int fail
where callee.hasDefinition() and
      exists(FunctionCall c | c.getTarget() = callee and inFail(c)) and
      total = count(FunctionCall c | c.getTarget() = callee | c) and
      fail = count(FunctionCall c | c.getTarget() = callee and inFail(c) | c)
select callee.getName() as fn, callee.getFile().getRelativePath() as file,
       total as call_sites, fail as fail_sites
