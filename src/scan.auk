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
  tests: model.TestStats,
  covered: {str: {int: int}},  // display path -> line -> hits, from the coverage reports
}

/// Settings that change what's found.
pub struct Settings {
  limits: checks.Limits,
  ignore: [str],               // path patterns relative to the scanned folder (glob.auk)
  disable: [str],              // rule ids switched off
  severity: {str: model.Sev},  // rule id -> severity to use instead
  require_reason: bool,        // flag sift:ignore comments that don't say why
  cache: bool,                 // return per-file results for the cache
  coverage: [coverage.Data],   // coverage reports read for this scan
  jobs: int,                   // files analyzed in parallel by this many tasks (1: serial)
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
  FileResult {
    findings: matched + random + checks.file(s, lim) + checks.functions(s, lim) + testcheck.check(s, fns),
    fns,
  }
}

/// One task's share of the files. Tasks share nothing, so each gets its own copy of the
/// sources, rules and settings, and its results are copied back.
async fn batch(srcs: [model.Source], compiled: [rules.Compiled], cwe_of: {str: str}, lim: checks.Limits): [FileResult] =
  srcs.map(s => one_file(s, compiled, cwe_of, lim))

/// Splits `items` (indexes with a cost) into `n` batches of about equal total cost: the
/// biggest first, each to the lightest batch so far.
fn balance(costs: [int], n: int): [[int]] {
  var bins: [[int]] = (0..n).map(_ => [])
  var load: [int] = (0..n).map(_ => 0)
  let order = (0..costs.len()).sort_by(k => -costs[k])
  for k in order {
    var best = 0
    for b in 1..n { if load[b] < load[best] { best = b } }
    bins[best] = bins[best] + [k]
    load[best] = load[best] + costs[k] + 1
  }
  bins.filter(b => b.len() > 0)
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
  // Cached files first; the rest are analyzed, in parallel when there's enough to share.
  var slots: [FileResult?] = []
  var hashes: [str] = []
  var todo: [int] = []
  var hits = 0
  for k, s in srcs {
    let h = if prev.len() > 0 || st.cache { cache.hash(s) } else { "" }
    hashes.push(h)
    match prev.get(s.path) {
      some(e) when e.hash == h => {
        hits += 1
        slots.push(some(FileResult { findings: e.findings, fns: e.fns }))
      }
      _ => {
        slots.push(none)
        todo.push(k)
      }
    }
  }
  let jobs = min(max(1, st.jobs), todo.len() / 8)
  if jobs <= 1 {
    for k in todo { slots[k] = some(one_file(srcs[k], compiled, cwe_of, st.limits)) }
  } else {
    let bins = balance(todo.map(k => srcs[k].lines.len()), jobs)
    let done = await bins.map(b => batch(b.map(i => srcs[todo[i]]), compiled, cwe_of, st.limits))
    for j, b in bins {
      for n, i in b { slots[todo[i]] = some(done[j][n]) }
    }
  }
  var results: [FileResult] = []
  var entries: {str: cache.Entry} = {}
  for k, s in srcs {
    let r = slots[k] else FileResult { findings: [], fns: [] }
    if st.cache { entries[s.path] = cache.Entry { hash: hashes[k], findings: r.findings, fns: r.fns } }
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
  let covered = coverage.match_files(srcs, st.coverage)
  let (tests, test_findings) = coverage.analyze(srcs, all_fns, st.coverage, covered, st.limits)
  found = found + checks.duplicates(srcs, st.limits.dup_window) + deadcode.find(srcs, all_fns) +
    test_findings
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
    tests,
    covered,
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
  let jobs = if st.jobs > 0 { st.jobs } else { cpus() }
  // Reading and scrubbing files is the other slow part: in parallel batches too.
  let n = min(jobs, paths.len() / 16)
  let loaded: [model.Source?] = if n <= 1 {
    paths.map(p => walk.load(p, display(p), reg.langs))
  } else {
    // Interleaved, so big and small folders spread across the tasks; order is restored below.
    let bins = (0..n).map(j => (0..paths.len()).filter(k => k % n == j))
    let done = await bins.map(b => load_batch(b.map(k => paths[k]), reg.langs))
    (0..paths.len()).map(k => done[k % n][k / n])
  }
  var srcs: [model.Source] = []
  for x in loaded {
    match x {
      some(s) => srcs.push(s)
      none => {}
    }
  }
  findings_in(srcs, reg, Settings { jobs, ..st }, prev)
}

async fn load_batch(paths: [str], langs: [model.LangSpec]): [model.Source?] uses fs =
  paths.map(p => walk.load(p, display(p), langs))

/// The machine's processor count (1 when it can't be told).
pub fn cpus(): int uses proc {
  for (cmd, args) in [("sysctl", ["-n", "hw.ncpu"]), ("nproc", [])] {
    match proc.run(cmd, args) {
      ok(out) => match int.parse(out.trim()) {
        ok(n) => if n > 0 { return n }
        err(_) => {}
      }
      err(_) => {}
    }
  }
  1
}

test "balanced batches" {
  let bins = balance([100, 10, 10, 10, 50, 40], 2)
  assert bins.len() == 2
  assert bins.flat_map(b => b).sort_by(k => k) == [0, 1, 2, 3, 4, 5]
  // 100+10 and 50+40+10+10.
  assert bins.map(b => b.map(k => [100, 10, 10, 10, 50, 40][k]).sum()).sort_by(x => x) == [110, 110]
}
