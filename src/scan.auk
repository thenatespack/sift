/// The analysis itself, shared by the command line (main.auk) and the library (lib.auk):
/// find files, read them, run every rule and check, apply suppressions and settings.

/// What a scan found, before scoring.
pub struct Analysis {
  srcs: [model.Source],
  findings: [model.Finding],
  nfuncs: int,
  funcs_per_file: {str: int},
  complexity: {str: int},  // summed cyclomatic complexity per file
  compiled: [rules.Compiled],
}

/// Settings that change what's found.
pub struct Settings {
  limits: checks.Limits,
  ignore: [str],               // path patterns relative to the scanned folder (glob.auk)
  disable: [str],              // rule ids switched off
  severity: {str: model.Sev},  // rule id -> severity to use instead
}

pub fn display(path: str): str = path.strip_prefix("./") else path

/// The absolute, normalized form of `path` (`.` and `..` resolved against the working
/// directory).
pub fn absolute(path: str): str uses env, proc {
  let cwd = env.get("PWD") else (proc.run("pwd", []) else "/").trim()
  let full = if path.starts_with("/") { path } else { "{cwd}/{path}" }
  var parts: [str] = []
  for seg in full.split("/") {
    if seg == "" || seg == "." {
      continue
    } else if seg == ".." {
      parts.pop()
    } else {
      parts.push(seg)
    }
  }
  "/" + parts.join("/")
}

/// A path relative to `base` (both absolute), or none when it isn't inside it.
pub fn inside(path: str, base: str): str? = if path == base {
  some("")
} else {
  path.strip_prefix(base + "/")
}

/// The project's name for reports: the scanned folder's (or file's) own name.
pub fn project_name(abs: str): str {
  let base = abs.split("/").last() else ""
  if base == "" { "/" } else { base }
}

/// Every finding in already-loaded sources.
pub fn findings_in(srcs: [model.Source], reg: ext.Registry, st: Settings): Analysis {
  let compiled = rules.compile(ext.all_rules(reg))
  var found: [model.Finding] = []
  var nfuncs = 0
  var per_file: {str: int} = {}
  var complexity: {str: int} = {}
  for s in srcs {
    let matched = rules.check(s, compiled)
    // Entropy catches secrets without a known format; skip lines a format rule already caught.
    let flagged = matched.filter(f => f.rule.starts_with("secret-")).map(f => f.line)
    let random = secrets.entropy_findings(s).filter(f => !flagged.contains(f.line))
    found = found + matched + random + checks.file(s, st.limits) + checks.functions(s, st.limits)
    let fs_ = funcs.find(s)
    nfuncs += fs_.len()
    per_file[s.path] = fs_.len()
    complexity[s.path] = fs_.map(f => f.complexity).sum()
  }
  found = found + checks.duplicates(srcs, st.limits.dup_window)
  let off = reg.disabled + st.disable
  found = checks.suppress(found, srcs).filter(f => !off.contains(f.rule)).map(
    f => match st.severity.get(f.rule) {
      some(v) => model.Finding { sev: v, ..f }
      none => f
    },
  )
  Analysis { srcs, findings: found, nfuncs, funcs_per_file: per_file, complexity, compiled }
}

/// Scans `root` (a folder or a file; `abs` is its absolute form).
pub fn analyze(root: str, abs: str, reg: ext.Registry, st: Settings): Analysis uses fs, env, proc {
  let is_dir = fs.is_dir(abs)
  let paths = walk.collect(root, reg.langs).filter(p => {
    if st.ignore.len() == 0 || !is_dir { return true }
    let rel = inside(absolute(p), abs) else p
    !glob.any(st.ignore, rel)
  })
  var srcs: [model.Source] = []
  for p in paths {
    match walk.load(p, display(p), reg.langs) {
      some(s) => srcs.push(s)
      none => {}
    }
  }
  findings_in(srcs, reg, st)
}
