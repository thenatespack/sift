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
  paths: Paths,                // how the display paths map back to real ones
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
  mutation: [mutation.Report], // mutation testing reports read for this scan
  jobs: int,                   // files analyzed in parallel by this many tasks (1: serial)
  overrides: [config.Override],  // settings for some paths only
  anchor: str,                 // absolute folder `ignore` and override paths start from ("": the scanned folder)
  rel: {str: str},             // display path -> path from `anchor` (filled in by analyze)
}

/// How a scan shows paths. Inside the working folder: relative to it (`src/app.py`), as a
/// shell or editor would open them. Elsewhere: relative to the scanned folder, not absolute.
pub struct Paths { cwd: str, base: str }  // base: the folder display paths are relative to

pub fn paths_for(abs: str, is_dir: bool, cwd: str): Paths {
  let dir = if is_dir { abs } else { parent(abs) }
  Paths { cwd, base: if inside(abs, cwd) is some(_) { cwd } else { dir } }
}

/// A walked path (relative to the working folder, or absolute) as reports show it.
pub fn show(p: Paths, path: str): str {
  let a = absolute_from(path, p.cwd)
  match inside(a, p.base) {
    some("") => a.split("/").last() else a
    some(r) => r
    none => a
  }
}

/// The absolute path of a display path.
pub fn resolve(p: Paths, shown: str): str =
  if shown.starts_with("/") { shown } else { absolute_from(shown, p.base) }

fn parent(p: str): str {
  let parts = p.split("/")
  if parts.len() <= 2 { "/" } else { parts.take(parts.len() - 1).join("/") }
}

pub fn display(path: str): str = path.strip_prefix("./") else path

/// The working folder. `pwd -L` keeps a symlinked path the shell shows only when $PWD really
/// names the working folder: a program started from a script or another process can inherit
/// a $PWD that doesn't, which once made relative paths resolve against the wrong folder.
pub fn cwd(): str uses env, proc {
  let p = (proc.run("pwd", ["-L"]) else "").trim()
  if p.starts_with("/") { p } else { env.get("PWD") else "/" }
}

/// The absolute, normalized form of `path` (`.` and `..` resolved against the working
/// folder).
pub fn absolute(path: str): str uses env, proc = absolute_from(path, cwd())

/// `path` made absolute against `cwd`, with `.` and `..` resolved.
pub fn absolute_from(path: str, cwd: str): str {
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
  // A key in test code or fixtures is usually a sample (test vectors, a self-signed test
  // certificate): still worth a look, but not an emergency.
  let graded = matched.map(f => if f.rule.starts_with("secret-") && f.line > 0 && (s.tests.get(f.line - 1) else false) {
    model.Finding { sev: model.Low, message: f.message + " (in test code: rotate it if it's real)", ..f }
  } else {
    f
  })
  FileResult {
    findings: graded + random + checks.file(s, lim) + checks.functions(s, lim) + testcheck.check(s, fns),
    fns,
  }
}

/// One task's share of the files. Tasks share nothing, so each gets its own copy of the
/// sources, rules and settings, and its results are copied back.
async fn batch(srcs: [model.Source], compiled: [rules.Compiled], cwe_of: {str: str}, lims: [checks.Limits]): [FileResult] =
  (0..srcs.len()).map(k => one_file(srcs[k], compiled, cwe_of, lims[k]))

/// The [[override]] tables that apply to a file, in order.
fn matching(st: Settings, path: str): [config.Override] {
  if st.overrides.len() == 0 { return [] }
  let rel = st.rel.get(path) else path
  st.overrides.filter(o => glob.any(o.paths, rel))
}

/// Whether a rule is off for a file: the project's `disable`, then each override in order.
fn switched_off(rule: str, off: [str], ms: [config.Override]): bool {
  var x = off.contains(rule)
  for o in ms {
    if o.disable.contains(rule) { x = true }
    if o.enable.contains(rule) { x = false }
  }
  x
}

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
  // Per-file settings from [[override]] tables.
  var matched: {str: [config.Override]} = {}
  var lims: {str: checks.Limits} = {}
  for s in srcs {
    let ms = matching(st, s.path)
    matched[s.path] = ms
    var l = st.limits
    for o in ms { l = config.with_limits(l, o.limits) }
    lims[s.path] = l
  }
  for k, s in srcs {
    let lim = lims[s.path]
    // A file whose limits differ from the project's keys its cache entry by them too.
    let extra = if lim == st.limits { "" } else { "/" + json.str(lim.to_value()) }
    let h = if prev.len() > 0 || st.cache { cache.hash(s) + extra } else { "" }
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
    for k in todo { slots[k] = some(one_file(srcs[k], compiled, cwe_of, lims[srcs[k].path])) }
  } else {
    let bins = balance(todo.map(k => srcs[k].lines.len()), jobs)
    let done = await bins.map(b => batch(b.map(i => srcs[todo[i]]), compiled, cwe_of, b.map(i => lims[srcs[todo[i]].path])))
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
  let (tests0, test_findings0) = coverage.analyze(srcs, all_fns, st.coverage, covered, st.limits)
  let (mstats, mfindings) = mutation.analyze(srcs, st.mutation)
  let tests = model.TestStats { mutation: mstats, ..tests0 }
  let test_findings = test_findings0 + mfindings
  found = found + checks.duplicates(srcs, st.limits.dup_window) + deadcode.find(srcs, all_fns) +
    test_findings
  let off = reg.disabled + st.disable
  let ids = rules.all().map(x => x.id) + reg.rules.map(x => x.id) + off + ignores.STRUCTURAL
  let (kept, directives, notes) = ignores.apply(found, srcs, ids, st.require_reason)
  let ms_of = (f: model.Finding) => matched.get(f.file) else []
  // Generated files: only security findings (a leaked key or an injection in generated code
  // is still real; its length, duplication and style aren't anyone's to fix).
  var gen: {str: bool} = {}
  for s in srcs { if walk.generated(s) { gen[s.path] = true } }
  found = (kept + notes).filter(f => !switched_off(f.rule, off, ms_of(f)) &&
    !(gen.contains(f.file) && !(f.category is model.Security))).map(f => {
    var sev = st.severity.get(f.rule)
    for o in ms_of(f) {
      match o.severity.get(f.rule) {
        some(v) => sev = some(v)
        none => {}
      }
    }
    match sev {
      some(v) => model.Finding { sev: v, ..f }
      none => f
    }
  })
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
    paths: Paths { cwd: "", base: "" },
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
  let here = cwd()
  let ps = paths_for(abs, is_dir, here)
  // `ignore` and override paths start from the config's folder (else the scanned one).
  let anchor = if st.anchor != "" { st.anchor } else if is_dir { abs } else { parent(abs) }
  let from_anchor = (p: str) => {
    let a = absolute_from(p, here)
    inside(a, anchor) else a
  }
  let paths = walk.collect(root, reg.langs).filter(p => {
    if st.ignore.len() == 0 || !is_dir { return true }
    !glob.any(st.ignore, from_anchor(p))
  })
  let jobs = if st.jobs > 0 { st.jobs } else { cpus() }
  // Reading and scrubbing files is the other slow part: in parallel batches too.
  let n = min(jobs, paths.len() / 16)
  let loaded: [model.Source?] = if n <= 1 {
    paths.map(p => walk.load(p, show(ps, p), reg.langs))
  } else {
    // Interleaved, so big and small folders spread across the tasks; order is restored below.
    let bins = (0..n).map(j => (0..paths.len()).filter(k => k % n == j))
    let done = await bins.map(b => load_batch(b.map(k => paths[k]), ps, reg.langs))
    (0..paths.len()).map(k => done[k % n][k / n])
  }
  var srcs: [model.Source] = []
  for x in loaded {
    match x {
      some(s) => srcs.push(s)
      none => {}
    }
  }
  var rel: {str: str} = {}
  if st.overrides.len() > 0 {
    for s in srcs { rel[s.path] = from_anchor(resolve(ps, s.path)) }
  }
  let an = findings_in(srcs, reg, Settings { jobs, rel, ..st }, prev)
  Analysis { paths: ps, ..an }
}

async fn load_batch(paths: [str], ps: Paths, langs: [model.LangSpec]): [model.Source?] uses fs =
  paths.map(p => walk.load(p, show(ps, p), langs))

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

test "display paths" {
  let inside_cwd = paths_for("/home/me/app", true, "/home/me/app")
  assert show(inside_cwd, "./src/a.py") == "src/a.py"
  assert resolve(inside_cwd, "src/a.py") == "/home/me/app/src/a.py"
  let sub = paths_for("/home/me/app/src", true, "/home/me/app")
  assert show(sub, "src/a.py") == "src/a.py"
  // Scanned from somewhere else: relative to the project, not absolute.
  let away = paths_for("/home/me/app", true, "/tmp")
  assert show(away, "/home/me/app/src/a.py") == "src/a.py"
  assert resolve(away, "src/a.py") == "/home/me/app/src/a.py"
  let file = paths_for("/home/me/app/x.py", false, "/tmp")
  assert show(file, "/home/me/app/x.py") == "x.py"
  assert absolute_from("../b/./c", "/x/y") == "/x/b/c"
}

test "overrides change limits, rules and severities per path" {
  let reg = ext.builtin()
  let long_fn = "def f(a):\n" + (0..60).map(i => "    x{i} = a\n").join("") + "    return a\n"
  let a = walk.from_text("src/app.py", "src/app.py", long_fn, reg.langs)
  let t = walk.from_text("tests/test_app.py", "tests/test_app.py", long_fn + "def test_x():\n    assert f(1) == 1\n", reg.langs)
  let o = config.Override {
    paths: ["tests/"],
    limits: {"function_lines": 100},
    disable: [],
    enable: [],
    severity: {"test-no-assert": model.High},
  }
  let st = Settings {
    limits: checks.DEFAULT_LIMITS,
    ignore: [],
    disable: [],
    severity: {},
    require_reason: false,
    cache: false,
    coverage: [],
    mutation: [],
    jobs: 1,
    overrides: [o],
    anchor: "",
    rel: {},
  }
  let got = findings_in([a, t], reg, st, {}).findings.filter(f => f.rule == "long-function").map(f => f.file)
  assert got == ["src/app.py"]
  let off = Settings { overrides: [config.Override { disable: ["long-function"], paths: ["src/**"], ..o }], ..st }
  // Off in src/; tests/ no longer has its 100-line allowance, so it's flagged there.
  assert findings_in([a, t], reg, off, {}).findings.filter(f => f.rule == "long-function").map(f => f.file) == ["tests/test_app.py"]
  let back = Settings { disable: ["long-function"], overrides: [config.Override { enable: ["long-function"], paths: ["*.py"], limits: {}, ..o }], ..st }
  assert findings_in([a, t], reg, back, {}).findings.filter(f => f.rule == "long-function").len() == 2
}
