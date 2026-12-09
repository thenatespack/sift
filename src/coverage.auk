/// Code coverage and test reach.
///
/// Sift doesn't run tests: it reads the coverage report your test runner writes, in any of
///   LCOV           lcov.info (Jest, Vitest, c8, cargo-llvm-cov, grcov, gcov/lcov, excoveralls)
///   Cobertura XML  coverage.xml (coverage.py `coverage xml`, Coverlet, PHPUnit, gcovr)
///   Go             coverage.out (`go test -coverprofile=coverage.out`)
///   JaCoCo XML     jacoco.xml (Java, Kotlin)
/// found in the usual places (DEFAULT_PATHS) or given with --coverage. Report paths are matched
/// to scanned files by their trailing path segments, so absolute paths, paths from another
/// checkout and Go import paths all work.
///
/// Without a report, test reach is estimated from names: a function counts as referenced when
/// its name appears in test code.

pub struct FileCov { path: str, lines: {int: int} }  // line -> hit count

pub struct Data { source: str, files: [FileCov] }

pub let DEFAULT_PATHS = [
  "coverage/lcov.info",
  "lcov.info",
  "coverage/lcov/lcov.info",
  "cover/lcov.info",
  "coverage.lcov",
  "target/coverage/lcov.info",
  "coverage.xml",
  "coverage/cobertura-coverage.xml",
  "cobertura.xml",
  "coverage.cobertura.xml",
  "coverage.out",
  "cover.out",
  "coverage.txt",
  "target/site/jacoco/jacoco.xml",
  "build/reports/jacoco/test/jacocoTestReport.xml",
]

fn add(m: var {str: {int: int}}, order: var [str], path: str, line: int, hits: int) {
  if path == "" || line <= 0 { return }
  if !m.contains(path) {
    m[path] = {}
    order.push(path)
  }
  var ls = m[path]
  ls[line] = (ls.get(line) else 0) + hits
  m[path] = ls
}

fn collect(m: {str: {int: int}}, order: [str], source: str): Data =
  Data { source, files: order.map(p => FileCov { path: p, lines: m[p] }) }

fn attr(line: str, name: str): str? {
  let k = line.find(" {name}=\"") else { return none }
  let rest = line[k + name.len() + 3..line.len()]
  let e = rest.find("\"") else { return none }
  some(rest[0..e])
}

/// LCOV: `SF:<path>`, `DA:<line>,<hits>`, `end_of_record`.
pub fn lcov(text: str, source: str): Data {
  var m: {str: {int: int}} = {}
  var order: [str] = []
  var file = ""
  for l in text.lines() {
    if l.starts_with("SF:") {
      file = l[3..l.len()].trim()
    } else if l.starts_with("DA:") {
      let parts = l[3..l.len()].split(",")
      let n = int.parse(parts.get(0) else "") else 0
      let h = int.parse((parts.get(1) else "").trim()) else 0
      add(&m, &order, file, n, h)
    } else if l.starts_with("end_of_record") {
      file = ""
    }
  }
  collect(m, order, source)
}

/// Cobertura XML: `<class filename="...">` then `<line number="3" hits="1"/>`.
pub fn cobertura(text: str, source: str): Data {
  var m: {str: {int: int}} = {}
  var order: [str] = []
  var file = ""
  var roots: [str] = []
  for raw in text.replace("><", ">\n<").lines() {
    let l = raw.trim()
    if l.starts_with("<source>") {
      roots.push(l.replace("<source>", "").replace("</source>", "").trim())
    } else if l.starts_with("<class ") {
      file = attr(l, "filename") else ""
      if roots.len() > 0 && !file.starts_with("/") && roots[0] != "." && roots[0] != "" {
        file = (roots[0].strip_suffix("/") else roots[0]) + "/" + file
      }
    } else if l.starts_with("<line ") && file != "" {
      let n = int.parse(attr(l, "number") else "") else 0
      let h = int.parse(attr(l, "hits") else "") else 0
      add(&m, &order, file, n, h)
    } else if l.starts_with("</class>") {
      file = ""
    }
  }
  collect(m, order, source)
}

/// JaCoCo XML: `<package name="com/acme">`, `<sourcefile name="A.java">`, `<line nr="3" ci="2"/>`.
pub fn jacoco(text: str, source: str): Data {
  var m: {str: {int: int}} = {}
  var order: [str] = []
  var pkg = ""
  var file = ""
  for raw in text.replace("><", ">\n<").lines() {
    let l = raw.trim()
    if l.starts_with("<package ") {
      pkg = attr(l, "name") else ""
    } else if l.starts_with("<sourcefile ") {
      let name = attr(l, "name") else ""
      file = if pkg == "" { name } else { "{pkg}/{name}" }
    } else if l.starts_with("<line ") && file != "" {
      let n = int.parse(attr(l, "nr") else "") else 0
      let h = int.parse(attr(l, "ci") else "") else 0
      add(&m, &order, file, n, h)
    } else if l.starts_with("</sourcefile>") {
      file = ""
    }
  }
  collect(m, order, source)
}

/// Go cover profile: `mode: set`, then `pkg/file.go:12.5,15.2 3 1` (statements, count).
pub fn gocover(text: str, source: str): Data {
  var m: {str: {int: int}} = {}
  var order: [str] = []
  for l in text.lines() {
    if l.starts_with("mode:") || l.trim() == "" { continue }
    let colon = l.find(".go:") else { continue }
    let file = l[0..colon + 3]
    let rest = l[colon + 4..l.len()]
    let parts = rest.split(" ")
    if parts.len() < 3 { continue }
    let span = parts[0].split(",")
    let from = int.parse((span.get(0) else "").split(".")[0]) else 0
    let to = int.parse((span.get(1) else "").split(".")[0]) else 0
    let count = int.parse(parts[2].trim()) else 0
    // A block's lines: its first line through its last (the closing line holds no statement).
    for n in from..=max(from, to - 1) { add(&m, &order, file, n, count) }
  }
  collect(m, order, source)
}

/// Any supported report, by its contents.
pub fn parse(text: str, source: str): Data! {
  let head = text.trim_start()
  if head.starts_with("mode:") { return gocover(text, source) }
  if text.contains("\nSF:") || head.starts_with("SF:") || head.starts_with("TN:") {
    return lcov(text, source)
  }
  if text.contains("<report") && text.contains("<sourcefile") { return jacoco(text, source) }
  if text.contains("<coverage") && text.contains("<class ") { return cobertura(text, source) }
  fail("{source}: not a coverage report Sift reads (LCOV, Cobertura XML, Go cover profile or JaCoCo XML)")
}

/// The reports in their usual places under `root`.
pub fn discover(root: str): [str] uses fs =
  DEFAULT_PATHS.map(p => "{root}/{p}").filter(p => fs.exists(p))

/// Reads reports; a missing or unreadable one is an error, a stale one isn't detected.
pub fn load(paths: [str]): [Data]! uses fs {
  var out: [Data] = []
  for p in paths {
    let text = fs.read(p) else { return fail("--coverage: can't read {p}") }
    out.push(parse(text, p)?)
  }
  out
}

fn segments(p: str): [str] =
  p.replace("\\", "/").split("/").filter(s => s != "" && s != "." && s != "..")

/// Each scanned file's covered lines (display path -> line -> hits), matched by the longest
/// run of equal trailing path segments; a file named only by an ambiguous base name is skipped.
pub fn match_files(srcs: [model.Source], data: [Data]): {str: {int: int}} {
  var by_path: {str: [FileCov]} = {}
  for d in data {
    for f in d.files {
      var xs = by_path.get(f.path) else []
      xs.push(f)
      by_path[f.path] = xs
    }
  }
  var out: {str: {int: int}} = {}
  for src, theirs in match_paths(srcs, by_path.keys()) {
    var lines: {int: int} = {}
    for p in theirs {
      for f in by_path[p] {
        for n, h in f.lines { lines[n] = (lines.get(n) else 0) + h }
      }
    }
    out[src] = lines
  }
  out
}

/// Which report paths each scanned file is (display path -> report paths): the longest run
/// of equal trailing path segments wins; a bare base name shared by several files is skipped.
pub fn match_paths(srcs: [model.Source], paths: [str]): {str: [str]} {
  var by_base: {str: [str]} = {}
  for p in paths.unique() {
    let base = segments(p).last() else ""
    var xs = by_base.get(base) else []
    xs.push(p)
    by_base[base] = xs
  }
  var out: {str: [str]} = {}
  for s in srcs {
    let mine = segments(s.path)
    let cands = by_base.get(mine.last() else "") else []
    if cands.len() == 0 { continue }
    let score = (p: str) => {
      let theirs = segments(p)
      var k = 0
      while k < mine.len() && k < theirs.len() && mine[mine.len() - 1 - k] == theirs[theirs.len() - 1 - k] {
        k += 1
      }
      k
    }
    let best = cands.map(p => score(p)).max() else 0
    let top = cands.filter(p => score(p) == best)
    if best == 0 || (top.len() > 1 && best == 1) { continue }
    out[s.path] = top
  }
  out
}

fn pct(a: int, b: int): float = if b == 0 { 0.0 } else { float(a * 1000 / b) / 10.0 }

let SKIP_NAMES = ["main", "init", "new", "__init__", "setup", "setUp", "tearDown", "constructor"]

/// A function worth asking "is this tested?" about.
fn subject(s: model.Source, f: model.Func): bool =
  !(s.lang is model.Config) && !(s.tests.get(f.start) else false) && f.name.len() >= 3 &&
    !SKIP_NAMES.contains(f.name)

fn words(s: str): [str] {
  var out: [str] = []
  var w: [char] = []
  for c in s.chars() {
    if c.is_alpha() || c.is_digit() || c == '_' {
      w.push(c)
    } else if w.len() > 0 {
      out.push(str(w))
      w = []
    }
  }
  if w.len() > 0 { out.push(str(w)) }
  out
}

/// Whether a function is part of its module's public surface, by each language's rules.
/// Unknown cases count as public.
fn public(lang: model.Lang, name: str, line: str): bool {
  let t = line.trim()
  let first = name.chars().first() else 'x'
  match lang.name() {
    "Go" => first.is_alpha() && first.upper() == first
    "Python" => !name.starts_with("_")
    "JavaScript" | "TypeScript" => t.starts_with("export ") || t.contains("module.exports")
    "Rust" | "Auk" => t.starts_with("pub ") || t.starts_with("pub(")
    "Java" | "C#" | "PHP" | "Swift" => t.contains("public ") || t.contains("open ")
    "Kotlin" => !(t.contains("private ") || t.contains("internal ") || t.contains("protected "))
    "Elixir" => !t.starts_with("defp ")
    _ => !name.starts_with("_") && !name.starts_with("#")
  }
}

fn finding(s: model.Source, f: model.Func, rule: str, sev: model.Sev, msg: str): model.Finding =
  model.Finding {
    rule,
    category: model.Quality,
    sev,
    file: s.path,
    line: f.start + 1,
    message: msg,
    snippet: (s.lines.get(f.start) else "").trim(),
    effort: 15 + f.complexity * 3,
  }

/// Test statistics and findings for the whole scan: complex functions no test runs (with a
/// coverage report) or no test names (without one). `cov` is match_files' result.
pub fn analyze(
  srcs: [model.Source],
  fns: [[model.Func]],
  data: [Data],
  cov: {str: {int: int}},
  lim: checks.Limits,
): (model.TestStats, [model.Finding]) {
  // Tests, and the words used in test code.
  var tests = 0
  var skipped = 0
  var test_files = 0
  var used: {str: bool} = {}
  for k, s in srcs {
    if !s.tests.any(t => t) { continue }
    let bs = testcheck.blocks(s, fns[k])
    tests += bs.len()
    skipped += bs.filter(b => b.skipped).len()
    if bs.len() > 0 { test_files += 1 }
    for i in 0..s.code.len() {
      if (s.tests.get(i) else false) {
        for w in words(s.code[i]) { used[w] = true }
      }
    }
  }
  let threshold = max(5, lim.complexity / 2)
  var out: [model.Finding] = []
  var functions = 0
  var referenced = 0
  var total = 0
  var hit = 0
  var matched = 0
  var missing = 0
  var per_file: [model.FileCoverage] = []
  var risks: [model.FuncRisk] = []
  var beyond = 0  // files the report says have lines past their end: it's out of date
  for k, s in srcs {
    if s.lang is model.Config || s.tests.all(t => t) { continue }
    let lines = cov.get(s.path)
    match lines {
      some(ls) => {
        matched += 1
        if (ls.keys().max() else 0) > s.lines.len() { beyond += 1 }
        let n = ls.len()
        let c = ls.values().filter(h => h > 0).len()
        total += n
        hit += c
        if n > 0 { per_file.push(model.FileCoverage { path: s.path, lines: n, covered: c, percent: pct(c, n) }) }
      }
      none => if data.len() > 0 && fns[k].len() > 0 { missing += 1 }
    }
    for f in fns[k] {
      if !subject(s, f) { continue }
      functions += 1
      if used.contains(f.name) { referenced += 1 }
      if f.complexity >= 3 {
        let pct_run = match lines {
          some(ls) => {
            let body = (f.start + 1..=f.end).filter(n => ls.contains(n + 1))
            if body.len() == 0 { -1.0 } else { pct(body.filter(n => (ls.get(n + 1) else 0) > 0).len(), body.len()) }
          }
          none => -1.0
        }
        let untested = if pct_run >= 0.0 { 100.0 - pct_run } else if used.contains(f.name) { 30.0 } else { 100.0 }
        if untested > 0.0 {
          risks.push(model.FuncRisk {
            file: s.path,
            name: f.name,
            line: f.start + 1,
            complexity: f.complexity,
            covered: pct_run,
            tested: used.contains(f.name),
            commits: 0,
            risk: int(float(f.complexity) * untested),
          })
        }
      }
      if f.complexity < threshold { continue }
      match lines {
        some(ls) => {
          // The head line runs when the module loads (Python `def`, JS declarations): body only.
          let body = (f.start + 1..=f.end).filter(n => ls.contains(n + 1))
          if body.len() > 0 && body.all(n => (ls.get(n + 1) else 0) == 0) {
            let sev = if f.complexity > lim.complexity { model.Medium } else { model.Low }
            out.push(finding(s, f, "uncovered-function", sev, "Function `{f.name}` (complexity {f.complexity}) is never run by the tests; add tests for its branches"))
          }
        }
        none => if data.len() == 0 && tests > 0 && !used.contains(f.name) {
          let line = s.lines.get(f.start) else ""
          let before = if f.start > 0 { s.lines[f.start - 1] } else { "" }
          // Only public functions: private helpers and methods are tested through their
          // callers, which do get named.
          if public(s.lang, f.name, line) && !deadcode.private(s.lang, f.name, line, before, s.lines) {
            out.push(finding(s, f, "untested-function", model.Low, "No test mentions function `{f.name}` (complexity {f.complexity}); add tests for it"))
          }
        }
      }
    }
  }
  let coverage = if data.len() == 0 {
    none
  } else {
    some(model.CoverageStats {
      sources: data.map(d => d.source),
      lines: total,
      covered: hit,
      percent: pct(hit, total),
      files_matched: matched,
      files_missing: missing,
      diff_lines: 0,
      diff_covered: 0,
      diff_percent: 0.0,
      files: per_file.sort_by(f => (f.percent, -f.lines)).take(20),
      stale: beyond,
    })
  }
  let stats = model.TestStats {
    test_files,
    tests,
    skipped,
    functions,
    referenced,
    referenced_percent: pct(referenced, functions),
    coverage,
    risky: risks.sort_by(r => -r.risk).take(200),
    mutation: none,
  }
  (stats, out)
}

/// The riskiest functions once change history is known: `commits` maps display paths to
/// recent commits. Risk grows with complexity, the untested share and how often it changes.
pub fn rank(t: model.TestStats, commits: {str: int}): model.TestStats {
  let rs = t.risky.map(r => {
    let c = commits.get(r.file) else 0
    model.FuncRisk { commits: c, risk: r.risk * (1 + c) / 100, ..r }
  }).filter(r => r.risk > 0).sort_by(r => -r.risk).take(15)
  model.TestStats { risky: rs, ..t }
}

/// Marks the report stale: `n` scanned code files changed after it was written.
pub fn with_stale(t: model.TestStats, n: int): model.TestStats = match t.coverage {
  some(cs) => model.TestStats { coverage: some(model.CoverageStats { stale: max(cs.stale, n), ..cs }), ..t }
  none => t
}

/// Coverage of changed lines: (executable changed lines, covered ones). `changed` maps display
/// paths to changed line numbers.
pub fn diff(cov: {str: {int: int}}, changed: {str: [int]}): (int, int) {
  var n = 0
  var c = 0
  for path, lines in changed {
    let ls = cov.get(path) else { continue }
    for l in lines {
      match ls.get(l) {
        some(h) => {
          n += 1
          if h > 0 { c += 1 }
        }
        none => {}
      }
    }
  }
  (n, c)
}

pub fn with_diff(t: model.TestStats, n: int, c: int): model.TestStats = match t.coverage {
  some(cs) => model.TestStats {
    coverage: some(model.CoverageStats { diff_lines: n, diff_covered: c, diff_percent: pct(c, n), ..cs }),
    ..t,
  }
  none => t
}

test "formats parse" {
  let l = lcov("TN:\nSF:/home/ci/app/src/cart.js\nDA:1,1\nDA:2,0\nend_of_record\n", "lcov.info")
  assert l.files[0].path == "/home/ci/app/src/cart.js"
  assert l.files[0].lines == {1: 1, 2: 0}
  let c = cobertura(
    "<coverage><sources><source>/ci/proj</source></sources><packages><package><classes><class name=\"cart\" filename=\"app/cart.py\"><lines><line number=\"3\" hits=\"2\"/><line number=\"4\" hits=\"0\"/></lines></class></classes></package></packages></coverage>",
    "coverage.xml",
  )
  assert c.files[0].path == "/ci/proj/app/cart.py"
  assert c.files[0].lines == {3: 2, 4: 0}
  let g = gocover("mode: set\ngithub.com/acme/shop/cart/cart.go:5.20,7.2 2 1\ngithub.com/acme/shop/cart/cart.go:9.1,11.2 1 0\n", "coverage.out")
  assert g.files[0].path == "github.com/acme/shop/cart/cart.go"
  assert g.files[0].lines == {5: 1, 6: 1, 9: 0, 10: 0}
  let j = jacoco(
    "<report name=\"x\"><package name=\"com/acme\"><sourcefile name=\"Cart.java\"><line nr=\"7\" mi=\"0\" ci=\"3\"/><line nr=\"8\" mi=\"2\" ci=\"0\"/></sourcefile></package></report>",
    "jacoco.xml",
  )
  assert j.files[0].path == "com/acme/Cart.java"
  assert j.files[0].lines == {7: 3, 8: 0}
  assert parse("mode: count\n", "x") is ok(_)
  assert parse("hello", "x") is err(_)
}

fn src(path: str, text: str): model.Source = walk.from_text(path, path, text, ext.builtin().langs)

test "paths match by their trailing segments" {
  let a = src("src/cart.py", "x = 1\n")
  let b = src("lib/util/cart.py", "y = 1\n")
  let d = Data {
    source: "coverage.xml",
    files: [
      FileCov { path: "/ci/checkout/src/cart.py", lines: {1: 1} },
      FileCov { path: "/ci/checkout/lib/util/cart.py", lines: {1: 0} },
    ],
  }
  let m = match_files([a, b], [d])
  assert m["src/cart.py"] == {1: 1}
  assert m["lib/util/cart.py"] == {1: 0}
  // Only the base name in common, and two candidates: no guess.
  let c = src("other/cart.py", "z = 1\n")
  assert !match_files([c], [d]).contains("other/cart.py")
}

test "uncovered and untested functions" {
  assert public(model.Python, "risky", "def risky(a):")
  assert !public(model.Python, "_risky", "def _risky(a):")
  let body = "def risky(a, b):\n    if a:\n        if b:\n            return 1\n        elif a > b:\n            return 2\n    for x in a:\n        if x:\n            return 3\n    return 4\n\ndef simple():\n    return 1\n"
  let s = src("app/core.py", body)
  let t = src("tests/test_core.py", "def test_simple():\n    assert simple() == 1\n")
  let fns = [funcs.find(s), funcs.find(t)]
  // No report: `risky` is complex and no test names it.
  let (st, fs_) = analyze([s, t], fns, [], {}, checks.DEFAULT_LIMITS)
  assert st.tests == 1
  assert st.functions == 2
  assert st.referenced == 1
  assert fs_.map(f => f.rule) == ["untested-function"]
  // With a report: lines 2-10 never ran.
  var ls: {int: int} = {}
  for n in 1..=13 { ls[n] = if n >= 2 && n <= 10 { 0 } else { 1 } }
  let d = Data { source: "coverage.xml", files: [FileCov { path: "app/core.py", lines: ls }] }
  let (st2, fs2) = analyze([s, t], fns, [d], match_files([s, t], [d]), checks.DEFAULT_LIMITS)
  assert fs2.map(f => f.rule) == ["uncovered-function"]
  let cs = st2.coverage else { return fail("no coverage") }
  assert cs.lines == 13
  assert cs.covered == 4
  assert cs.files_matched == 1
  // `risky` (complexity 7, none of its body run) ranks first; churn raises it further.
  assert st2.risky[0].name == "risky"
  assert st2.risky[0].covered == 0.0
  let ranked = rank(st2, {"app/core.py": 4})
  assert ranked.risky[0].commits == 4
  assert ranked.risky[0].risk == st2.risky[0].risk * 5 / 100
}
