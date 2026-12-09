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
  suppressions: [ignores.Directive],
  cache: {str: cache.Entry},  // this run's per-file results, to save (when Settings.cache)
  cache_hits: int,            // files whose results came from the cache
}

/// Settings that change what's found.
pub struct Settings {
  limits: checks.Limits,
  ignore: [str],               // path patterns relative to the scanned folder (glob.auk)
  disable: [str],              // rule ids switched off
  severity: {str: model.Sev},  // rule id -> severity to use instead
  require_reason: bool,        // flag sift:ignore comments that don't say why
  cache: bool,                 // return per-file results for the cache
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

/// One file's own findings (everything but cross-file checks) and its functions.
struct FileResult { findings: [model.Finding], fns: [model.Func] }

fn one_file(
  s: model.Source,
  compiled: [rules.Compiled],
  cwe_of: {str: str},
  lim: checks.Limits,
): FileResult {
  let fns = funcs.find(s)
  let matched = taint.adjust(s, rules.check(s, compiled), fns, id => cwe_of.get(id) else rules.cwe(id))
  // Entropy catches secrets without a known format; skip lines a format rule already caught.
  let flagged = matched.filter(f => f.rule.starts_with("secret-")).map(f => f.line)
  let random = secrets.entropy_findings(s).filter(f => !flagged.contains(f.line))
  FileResult { findings: matched + random + checks.file(s, lim) + checks.functions(s, lim), fns }
}

/// Every finding in already-loaded sources. `prev` holds cached per-file results from an
/// earlier run with the same settings (cache.auk): files whose text is unchanged skip
/// analysis. The cross-file checks (duplicates, dead code, suppressions) always run.
pub fn findings_in(
  srcs: [model.Source],
  reg: ext.Registry,
  st: Settings,
  prev: {str: cache.Entry},
): Analysis {
  let compiled = rules.compile(ext.all_rules(reg))
  let cwe_of = ext.cwes(reg)
  var results: [FileResult] = []
  var entries: {str: cache.Entry} = {}
  var hits = 0
  for s in srcs {
    let h = if prev.len() > 0 || st.cache { cache.hash(s) } else { "" }
    let r = match prev.get(s.path) {
      some(e) when e.hash == h => {
        hits += 1
        FileResult { findings: e.findings, fns: e.fns }
      }
      _ => one_file(s, compiled, cwe_of, st.limits)
    }
    if st.cache { entries[s.path] = cache.Entry { hash: h, findings: r.findings, fns: r.fns } }
    results.push(r)
  }
  var found: [model.Finding] = []
  var nfuncs = 0
  var per_file: {str: int} = {}
  var complexity: {str: int} = {}
  var all_fns: [[model.Func]] = []
  for k, s in srcs {
    let r = results[k]
    for f in r.findings { found.push(f) }
    all_fns.push(r.fns)
    nfuncs += r.fns.len()
    per_file[s.path] = r.fns.len()
    complexity[s.path] = r.fns.map(f => f.complexity).sum()
  }
  found = found + checks.duplicates(srcs, st.limits.dup_window) + deadcode.find(srcs, all_fns)
  let off = reg.disabled + st.disable
  let ids = rules.all().map(x => x.id) + reg.rules.map(x => x.id) + off + ignores.STRUCTURAL
  let (kept, directives, notes) = ignores.apply(found, srcs, ids, st.require_reason)
  found = (kept + notes).filter(f => !off.contains(f.rule)).map(
    f => match st.severity.get(f.rule) {
      some(v) => model.Finding { sev: v, ..f }
      none => f
    },
  )
  Analysis {
    srcs,
    findings: found,
    nfuncs,
    funcs_per_file: per_file,
    complexity,
    compiled,
    suppressions: directives,
    cache: entries,
    cache_hits: hits,
  }
}

/// Scans `root` (a folder or a file; `abs` is its absolute form).
pub fn analyze(
  root: str,
  abs: str,
  reg: ext.Registry,
  st: Settings,
  prev: {str: cache.Entry},
): Analysis uses fs, env, proc {
  let is_dir = fs.is_dir(abs)
  let paths = walk.collect(root, reg.langs).filter(p => {
    if st.ignore.len() == 0 || !is_dir { return true }
    let rel = inside(absolute(p), abs) else p
    !glob.any(st.ignore, rel)
  })
  // Reading and scrubbing files is the other slow part: in parallel batches too.
  var srcs: [model.Source] = []
  for p in paths {
    match walk.load(p, display(p), reg.langs) {
      some(s) => srcs.push(s)
      none => {}
    }
  }
  findings_in(srcs, reg, st, prev)
}
