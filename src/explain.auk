/// `sift explain <rule>`: what a rule looks for, why it matters, and an example before and
/// after the fix. The same text goes into SARIF (`help`) and the JSON report (`rules`).

pub struct Info {
  id: str,
  category: str,  // "security", ... ("" for checks whose category varies)
  severity: str,  // the rule's severity ("varies" for checks graded by size)
  languages: [str],
  cwe: str,
  title: str,
  fix: str,
  text: str,  // why it matters
  bad: str,
  good: str,
  source: str,  // "built in", or the extension file
}

/// Checks that aren't pattern rules: (id, category, severity, title).
let CHECKS = [
  ("long-function", "quality", "varies", "Function longer than the limit"),
  ("complexity", "quality", "varies", "Function with too many branches"),
  ("too-many-params", "quality", "varies", "Function with too many parameters"),
  ("deep-nesting", "smell", "medium", "Deeply nested code"),
  ("long-file", "quality", "varies", "File longer than the limit"),
  ("long-lines", "smell", "varies", "Lines longer than the limit"),
  ("mixed-indent", "smell", "low", "Tabs and spaces mixed for indentation"),
  ("commented-code", "debt", "low", "Commented-out code"),
  ("debt-fixme", "debt", "low", "FIXME note"),
  ("debt-bug", "debt", "low", "BUG note"),
  ("debt-hack", "debt", "low", "HACK note"),
  ("debt-xxx", "debt", "low", "XXX note"),
  ("debt-todo", "debt", "info", "TODO note"),
  ("duplicate-code", "quality", "varies", "Block duplicated elsewhere"),
  ("dead-code", "debt", "low", "Function nothing calls"),
  ("secret-high-entropy", "security", "high", "Random-looking value assigned to a secret-sounding name"),
  ("secret-in-history", "security", "high", "Secret removed from the code but still in git history"),
  ("unused-suppression", "debt", "low", "sift:ignore comment that hides nothing"),
  ("unknown-suppression", "debt", "low", "sift:ignore naming a rule that doesn't exist"),
  ("suppression-no-reason", "debt", "low", "sift:ignore without a reason"),
  ("test-no-assert", "quality", "medium", "Test that asserts nothing"),
  ("test-tautology", "quality", "medium", "Assertion that is always true"),
  ("test-weak-assert", "quality", "low", "Test that only checks a result exists"),
  ("test-swallows-failures", "quality", "medium", "Empty error handler inside a test"),
  ("test-skipped", "debt", "info", "Skipped or disabled test"),
  ("untested-function", "quality", "low", "Complex function no test mentions"),
  ("uncovered-function", "quality", "varies", "Complex function the tests never run"),
  ("test-nondeterministic", "quality", "low", "Assertion on the current time or a random value"),
  ("test-real-network", "quality", "low", "Test that calls a real server"),
  ("test-mocks-subject", "quality", "medium", "Test that asserts on the function it mocked"),
  ("test-snapshot-only", "quality", "info", "Test that only compares with a snapshot"),
  ("test-duplicate", "quality", "low", "Two tests with the same body"),
  ("test-surviving-mutant", "quality", "low", "Code change no test notices (mutation testing)"),
]

fn doc_for(id: str, own: rules.Rule?): (str, str, str) {
  match own {
    some(x) => if x.doc != "" { return (x.doc, x.bad, x.good) }
    none => {}
  }
  match docs.builtin(id) {
    some(d) => (d.text, d.bad, d.good)
    none => ("", "", "")
  }
}

/// Everything known about a rule id, from the built-in rules and checks and the loaded
/// extensions (disabled rules included).
pub fn lookup(id: str, reg: ext.Registry): Info? {
  let from_ext = reg.rules.find(x => x.id == id)
  let rule = if from_ext is some(_) { from_ext } else { rules.all().find(x => x.id == id) }
  match rule {
    some(x) => {
      let (title, own_fix) = export.split_message(x.message)
      let (text, bad, good) = doc_for(id, rule)
      some(Info {
        id,
        category: x.category.key(),
        severity: x.sev.name(),
        languages: x.langs,
        cwe: if x.cwe != "" { x.cwe } else { rules.cwe(id) },
        title,
        fix: if own_fix == "" { export.default_fix(id) } else { own_fix },
        text,
        bad,
        good,
        source: if from_ext is some(_) { reg.rules_from.get(id) else "extension" } else { "built in" },
      })
    }
    none => {
      let (_, cat, sev, title) = CHECKS.find(c => c.0 == id) else { return none }
      let (text, bad, good) = doc_for(id, none)
      some(Info {
        id,
        category: cat,
        severity: sev,
        languages: ["code"],
        cwe: rules.cwe(id),
        title,
        fix: export.default_fix(id),
        text,
        bad,
        good,
        source: "built in",
      })
    }
  }
}

/// Every rule id Sift knows, for suggestions.
pub fn all_ids(reg: ext.Registry): [str] =
  (rules.all().map(x => x.id) + reg.rules.map(x => x.id) + CHECKS.map(c => c.0)).unique().sort()

/// Edit distance between two short strings.
fn distance(a: str, b: str): int {
  let xs = a.chars()
  let ys = b.chars()
  var prev: [int] = (0..=ys.len()).map(j => j)
  for i in 1..=xs.len() {
    var cur = [i]
    for j in 1..=ys.len() {
      let cost = if xs[i - 1] == ys[j - 1] { 0 } else { 1 }
      cur.push(min(min(prev[j] + 1, cur[j - 1] + 1), prev[j - 1] + cost))
    }
    prev = cur
  }
  prev[ys.len()]
}

/// Ids close to a mistyped one: a small edit away, or containing it.
pub fn similar(id: str, reg: ext.Registry): [str] {
  let want = id.lower()
  all_ids(reg).filter(x => distance(x, want) <= 2 || (want.len() >= 3 && x.contains(want))).take(8)
}

/// Documentation for the rules behind some findings, for reports.
pub fn docs_for(findings: [model.Finding], reg: ext.Registry): {str: export.RuleDoc} {
  var out: {str: export.RuleDoc} = {}
  for id in findings.map(f => f.rule).unique().sort() {
    match lookup(id, reg) {
      some(i) => if i.text != "" || i.bad != "" {
        out[id] = export.RuleDoc { explain: i.text, bad: i.bad, good: i.good, help: markdown(i) }
      }
      none => {}
    }
  }
  out
}

fn indent(code: str): str = code.trim_end().lines().map(l => "    " + l).join("\n")

/// For the terminal.
pub fn text(i: Info): str {
  var o: [str] = []
  o.push(term.bold(i.id) + term.gray("  {i.category} · {i.severity} · {i.languages.join(", ")}" + if i.cwe != "" { " · {i.cwe}" } else { "" }))
  o.push("")
  o.push(i.title)
  if i.text != "" {
    o.push("")
    o.push(i.text)
  }
  if i.fix != "" {
    o.push("")
    o.push(term.bold("Fix: ") + i.fix)
  }
  if i.bad != "" {
    o.push("")
    o.push(term.red("Flagged:"))
    o.push(indent(i.bad))
  }
  if i.good != "" {
    o.push("")
    o.push(term.green("Fixed:"))
    o.push(indent(i.good))
  }
  o.push("")
  o.push(term.gray("Source: {i.source}. Hide one finding with a `sift:ignore {i.id} -- reason` comment, or switch the rule off with disable = [\"{i.id}\"] in .sift.toml."))
  o.join("\n")
}

/// Markdown, for SARIF `help` and pull request comments.
pub fn markdown(i: Info): str {
  var o: [str] = ["**{i.title}**"]
  if i.text != "" { o.push(i.text) }
  if i.fix != "" { o.push("**Fix:** {i.fix}") }
  if i.bad != "" { o.push("Flagged:\n\n```\n{i.bad.trim_end()}\n```") }
  if i.good != "" { o.push("Fixed:\n\n```\n{i.good.trim_end()}\n```") }
  if i.cwe.starts_with("CWE-") {
    o.push("[{i.cwe}](https://cwe.mitre.org/data/definitions/{i.cwe[4..i.cwe.len()]}.html)")
  }
  o.join("\n\n")
}

test "built-in rules and checks are found" {
  let reg = ext.builtin()
  let e = lookup("py-eval", reg) else { return fail("py-eval") }
  assert e.category == "security"
  assert e.cwe == "CWE-95"
  assert lookup("long-function", reg) is some(_)
  assert lookup("go-panic", reg) is some(_)
  assert lookup("nope", reg) is none
  assert similar("py-evl", reg).len() > 0
}
