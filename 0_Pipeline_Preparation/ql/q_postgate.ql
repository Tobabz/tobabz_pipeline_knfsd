












import cpp
import semmle.code.cpp.controlflow.Dominance


predicate gateCheck(Function f) {
  f.getName() = ["fh_verify", "nfsd_set_fh_dentry", "rqst_exp_find", "exp_find",
                 "check_security_flavor", "svc_xprt_set_valid", "nfsd_permission",
                 "nfsd_setuser", "nfsd_open_verified", "nfsd_lookup_dentry"]
}

predicate inScope(Function f) {
  f.getFile().getRelativePath().regexpMatch(
    "(fs/nfsd|fs/lockd|fs/nfs_common|fs/exportfs|net/sunrpc|net/handshake)/.*")
}

from FunctionCall gate, FunctionCall c, Function caller
where
  caller = gate.getEnclosingFunction() and
  inScope(caller) and
  gateCheck(gate.getTarget()) and
  c.getEnclosingFunction() = caller and
  c != gate and
  not gateCheck(c.getTarget()) and
  dominates(gate, c)
select caller.getName() as caller_fn,
       c.getTarget().getName() as callee_fn,
       c.getLocation().getStartLine() as site_line,
       gate.getTarget().getName() as gate_fn
