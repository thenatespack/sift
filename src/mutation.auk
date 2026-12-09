/// Mutation testing results: a mutation tool changes the code in small ways (`+` to `-`,
/// `return x` to `return 0`) and runs the tests each time. A change no test notices
/// "survives": that line runs under test, but nothing checks what it does. Coverage can't
/// show that; this can. Sift reads the tool's report:
///   Stryker        reports/mutation/mutation.json (JavaScript, TypeScript, C#, Scala)
///   PIT            target/pit-reports/mutations.xml (Java, Kotlin; timestampedReports=false)
///   cargo-mutants  mutants.out/outcomes.json (Rust)

pub struct Mutant {
  path: str,
  line: int,
  what: str,      // the change, e.g. "replaced + with -"
  survived: bool, // no test failed
}

pub struct Report { source: str, mutants: [Mutant] }

pub let DEFAULT_PATHS = [
  "reports/mutation/mutation.json",
  "reports/stryker/mutation.json",
  "mutation.json",
  "target/pit-reports/mutations.xml",
  "build/reports/pitest/mutations.xml",
  "mutants.out/outcomes.json",
]

fn field(m: {str: Value}, k: str): Value? = m.get(k)

fn str_of(v: Value?): str = match v {
  some(Value.Str(s)) => s
  some(Value.Int(n)) => str(n)
  _ => ""
}

fn int_of(v: Value?): int = match v {
  some(Value.Int(n)) => n
  some(Value.Str(s)) => int.parse(s) else 0
  _ => 0
}

fn map_of(v: Value?): {str: Value} = match v {
  some(Value.Map(m)) => m
  _ => {}
}

fn list_of(v: Value?): [Value] = match v {
  some(Value.List(xs)) => xs
  _ => []
}

/// Stryker's mutation-testing-report-schema JSON.
pub fn stryker(top: {str: Value}, source: str): Report {
  var out: [Mutant] = []
  for path, fv in map_of(field(top, "files")) {
    for mv in list_of(field(map_of(some(fv)), "mutants")) {
      let m = map_of(some(mv))
      let status = str_of(field(m, "status"))
      // Killed, Timeout and RuntimeError count as caught; NoCoverage as survived.
      if status == "Ignored" || status == "CompileError" || status == "Pending" { continue }
      let line = int_of(field(map_of(field(map_of(field(m, "location")), "start")), "line"))
      let repl = str_of(field(m, "replacement"))
      let what = str_of(field(m, "mutatorName")) + if repl != "" { ": `{repl.lines().first() else repl}`" } else { "" }
      out.push(Mutant { path, line, what, survived: status == "Survived" || status == "NoCoverage" })
    }
  }
  Report { source, mutants: out }
}

/// cargo-mutants' outcomes.json.
pub fn cargo_mutants(top: {str: Value}, source: str): Report {
  var out: [Mutant] = []
  for ov in list_of(field(top, "outcomes")) {
    let o = map_of(some(ov))
    let mutant = map_of(field(map_of(field(o, "scenario")), "Mutant"))
    if mutant.len() == 0 { continue }
    let summary = str_of(field(o, "summary"))
    if summary == "Unviable" { continue }
    let line = int_of(field(map_of(field(map_of(field(mutant, "span")), "start")), "line"))
    let fname = str_of(field(map_of(field(mutant, "function")), "function_name"))
    let what = "replace" + (if fname != "" { " in `{fname}`" } else { "" }) + " with `{str_of(field(mutant, "replacement"))}`"
    out.push(Mutant { path: str_of(field(mutant, "file")), line, what, survived: summary == "MissedMutant" })
  }
  Report { source, mutants: out }
}

fn tag(xml: str, name: str): str {
  let open = "<{name}>"
  let k = xml.find(open) else { return "" }
  let rest = xml[k + open.len()..xml.len()]
  let e = rest.find("</{name}>") else { return "" }
  rest[0..e].trim()
}

/// PIT's mutations.xml.
pub fn pit(text: str, source: str): Report {
  var out: [Mutant] = []
  let chunks = text.split("<mutation ")
  for chunk in chunks[min(1, chunks.len())..chunks.len()] {
    let head = chunk.split(">").first() else ""
    let status = (head.split("status='").get(1) else (head.split("status=\"").get(1) else "")).split("'").first() else ""
    let st = status.split("\"").first() else status
    if st == "NON_VIABLE" || st == "" { continue }
    let file = tag(chunk, "sourceFile")
    let cls = tag(chunk, "mutatedClass")
    let pkg = cls.split(".").take(max(0, cls.split(".").len() - 1)).join("/")
    out.push(Mutant {
      path: if pkg == "" { file } else { "{pkg}/{file}" },
      line: int.parse(tag(chunk, "lineNumber")) else 0,
      what: tag(chunk, "description").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"),
      survived: st == "SURVIVED" || st == "NO_COVERAGE",
    })
  }
  Report { source, mutants: out }
}

/// Any supported report, by its contents.
pub fn parse(text: str, source: str): Report! {
  let head = text.trim_start()
  if head.starts_with("<") {
    if text.contains("<mutations") { return pit(text, source) }
    return fail("{source}: not a mutation report Sift reads (Stryker JSON, PIT mutations.xml, cargo-mutants outcomes.json)")
  }
  let v = json.parse(text) else e => { return fail("{source}: not JSON: {json.message(e)}") }
  let top = map_of(some(v))
  if top.contains("files") && top.contains("schemaVersion") { return stryker(top, source) }
  if top.contains("outcomes") { return cargo_mutants(top, source) }
  fail("{source}: not a mutation report Sift reads (Stryker JSON, PIT mutations.xml, cargo-mutants outcomes.json)")
}

pub fn discover(root: str): [str] uses fs =
  DEFAULT_PATHS.map(p => "{root}/{p}").filter(p => fs.exists(p))

pub fn load(paths: [str]): [Report]! uses fs {
  var out: [Report] = []
  for p in paths {
    let text = fs.read(p) else { return fail("--mutation: can't read {p}") }
    out.push(parse(text, p)?)
  }
  out
}

fn pct(a: int, b: int): float = if b == 0 { 0.0 } else { float(a * 1000 / b) / 10.0 }

/// The mutation score and one finding per line where a change survived.
pub fn analyze(srcs: [model.Source], reports: [Report]): (model.MutationStats?, [model.Finding]) {
  if reports.len() == 0 { return (none, []) }
  let all = reports.flat_map(r => r.mutants)
  let matched = coverage.match_paths(srcs, all.map(m => m.path))
  var mine: {str: str} = {}  // report path -> display path
  for src, ps in matched {
    for p in ps { mine[p] = src }
  }
  var by_line: {str: [Mutant]} = {}
  var survived = 0
  var killed = 0
  for m in all {
    if m.survived { survived += 1 } else { killed += 1 }
    if !m.survived || m.line <= 0 { continue }
    let file = mine.get(m.path) else { continue }
    let k = "{file}:{m.line}"
    var xs = by_line.get(k) else []
    xs.push(Mutant { path: file, ..m })
    by_line[k] = xs
  }
  var by_path: {str: model.Source} = {}
  for s in srcs { by_path[s.path] = s }
  var out: [model.Finding] = []
  for _, ms in by_line {
    let m = ms[0]
    let more = if ms.len() > 1 { " (and {ms.len() - 1} more change{if ms.len() == 2 { "" } else { "s" }} here)" } else { "" }
    let snippet = match by_path.get(m.path) {
      some(s) => (s.lines.get(m.line - 1) else "").trim()
      none => ""
    }
    out.push(model.Finding {
      rule: "test-surviving-mutant",
      category: model.Quality,
      sev: model.Low,
      file: m.path,
      line: m.line,
      message: "No test fails when this line is changed ({m.what}){more}: it runs under test, but nothing checks what it does; add an assertion that would catch it",
      snippet,
      effort: 15,
    })
  }
  let stats = model.MutationStats {
    sources: reports.map(r => r.source),
    killed,
    survived,
    score: pct(killed, killed + survived),
  }
  (some(stats), out.sort_by(f => (f.file, f.line)))
}

test "stryker" {
  let r = parse(
    r"""{"schemaVersion":"1","thresholds":{"high":80,"low":60},"files":{"src/price.js":{"language":"javascript","source":"","mutants":[
      {"id":"1","mutatorName":"ArithmeticOperator","replacement":"s - i.price","location":{"start":{"line":2,"column":3},"end":{"line":2,"column":9}},"status":"Survived"},
      {"id":"2","mutatorName":"EqualityOperator","replacement":"country !== \"US\"","location":{"start":{"line":6,"column":3},"end":{"line":6,"column":9}},"status":"Killed"},
      {"id":"3","mutatorName":"BlockStatement","replacement":"{}","location":{"start":{"line":9,"column":3},"end":{"line":9,"column":9}},"status":"NoCoverage"}]}}}""",
    "mutation.json",
  )?
  assert r.mutants.len() == 3
  assert r.mutants.filter(m => m.survived).map(m => m.line) == [2, 9]
  let s = walk.from_text("src/price.js", "src/price.js", "a\nb\nc\nd\ne\nf\ng\nh\ni\n", ext.builtin().langs)
  let (st, fs_) = analyze([s], [r])
  let x = st else { return fail("no stats") }
  assert x.killed == 1
  assert x.survived == 2
  assert x.score == 33.3
  assert fs_.map(f => f.line) == [2, 9]
  assert fs_[0].message.contains("ArithmeticOperator: `s - i.price`")
}

test "pit and cargo-mutants" {
  let p = pit(
    "<?xml version=\"1.0\"?><mutations><mutation detected='false' status='SURVIVED' numberOfTestsRun='2'><sourceFile>Cart.java</sourceFile><mutatedClass>com.acme.Cart</mutatedClass><mutatedMethod>total</mutatedMethod><lineNumber>12</lineNumber><mutator>MathMutator</mutator><description>Replaced integer addition with subtraction</description></mutation><mutation detected='true' status='KILLED'><sourceFile>Cart.java</sourceFile><mutatedClass>com.acme.Cart</mutatedClass><lineNumber>14</lineNumber><description>negated conditional</description></mutation></mutations>",
    "mutations.xml",
  )
  assert p.mutants.map(m => (m.path, m.line, m.survived)) == [("com/acme/Cart.java", 12, true), ("com/acme/Cart.java", 14, false)]
  assert p.mutants[0].what == "Replaced integer addition with subtraction"
  let c = parse(
    r"""{"outcomes":[{"scenario":"Baseline","summary":"Success"},{"scenario":{"Mutant":{"package":"shop","file":"src/cart.rs","function":{"function_name":"total"},"span":{"start":{"line":7,"column":5},"end":{"line":7,"column":20}},"replacement":"0","genre":"FnValue"}},"summary":"MissedMutant"}]}""",
    "outcomes.json",
  )?
  assert c.mutants.map(m => (m.path, m.line, m.survived)) == [("src/cart.rs", 7, true)]
  assert c.mutants[0].what == "replace in `total` with `0`"
}
