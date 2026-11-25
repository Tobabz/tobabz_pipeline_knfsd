



import prep

string sline(Function f) {
  f.hasDefinition() and result = fnStartLine(f).toString()
  or
  not f.hasDefinition() and result = ""
}

string eline(Function f) {
  f.hasDefinition() and result = fnEndLine(f).toString()
  or
  not f.hasDefinition() and result = ""
}

string hasdef(Function f) {
  f.hasDefinition() and result = "1" or not f.hasDefinition() and result = "0"
}

string varargs(Function f) {
  f.isVarargs() and result = "1" or not f.isVarargs() and result = "0"
}

string macroOf(Function f) {
  macroArtifact(f) and result = min(macroArtifactMacro(f))
  or
  not macroArtifact(f) and result = ""
}

from Function f
select fnKey(f) as k, f.getName() as name, fnFile(f) as file,
       sline(f) as s, eline(f) as e, hasdef(f) as hd,
       f.getNumberOfParameters() as nparams, varargs(f) as va,
       fnRet(f) as ret, fnParams(f) as params, macroOf(f) as macro
