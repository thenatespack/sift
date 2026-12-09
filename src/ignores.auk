/// Suppression comments: `sift:ignore` on a line, `sift:ignore-next-line` on the line before,
/// `sift:ignore-file` anywhere in a file. Each can name the rules it hides and say why:
///
///   x = eval(s)  # sift:ignore py-eval -- input is a constant from config.py
///   # sift:ignore-next-line secret-*, insecure-http -- test fixture
///
/// Without rule ids a comment hides every rule. A comment that hides nothing is reported
/// (`unused-suppression`), and so is one naming a rule Sift doesn't know.

pub struct Directive {
  file: str,
  line: int,        // 1-based line of the comment
  scope: str,       // "line", "next-line" or "file"
  rules: [str],     // rule ids, or prefixes ending in `*`; [] hides every rule
  unknown: [str],   // ids it names that aren't rules
  reason: str,      // the text after `--` ("" if none)
  hidden: int,      // findings it hid
}

/// Rule ids produced by checks rather than pattern rules (see checks.auk, secrets.auk).
pub let STRUCTURAL = [
  "long-function",
  "complexity",
  "too-many-params",
  "deep-nesting",
  "long-file",
  "long-lines",
  "mixed-indent",
  "commented-code",
  "debt-fixme",
  "debt-bug",
  "debt-hack",
  "debt-xxx",
  "debt-todo",
  "duplicate-code",
  "dead-code",
  "secret-high-entropy",
  "secret-in-history",
  "unused-suppression",
  "unknown-suppression",
  "suppression-no-reason",
  "test-no-assert",
  "test-tautology",
  "test-weak-assert",
  "test-swallows-failures",
  "test-skipped",
  "untested-function",
  "uncovered-function",
  "test-nondeterministic",
  "test-real-network",
  "test-mocks-subject",
  "test-snapshot-only",
  "test-duplicate",
  "test-surviving-mutant",
]

fn id_char(c: char): bool = c.is_alpha() || c.is_digit() || c == '-' || c == '_' || c == '*' || c == '.'

/// Whether `pat` (an id, or a prefix ending in `*`) names `rule`.
pub fn names(pat: str, rule: str): bool = match pat.strip_suffix("*") {
  some(prefix) => rule.starts_with(prefix)
  none => pat == rule
}

fn known(tok: str, ids: [str]): bool = ids.any(i => names(tok, i))

/// The directive in one comment's text, if any: (scope, rules, unknown ids, reason).
/// It must open the comment (`# sift:ignore ...`), so prose that mentions it doesn't count.
/// `raw` is set for a whole line of a config file, where the comment marker is still there.
pub fn parse(text: str, ids: [str], raw: bool): (str, [str], [str], str)? {
  let at = text.find("sift:ignore") else { return none }
  let before = text[0..at].trim_end()
  let opens = if raw {
    ["#", "//", ";", "--"].any(m => before.ends_with(m))
  } else {
    // Doc and block comment markers left in the comment text: `///`, `//!`, ` * `.
    before.chars().all(c => c == '/' || c == '!' || c == '*' || c == '-' || c == ' ')
  }
  if !opens { return none }
  var rest = text[at + "sift:ignore".len()..text.len()]
  var scope = "line"
  if rest.starts_with("-next-line") {
    scope = "next-line"
    rest = rest["-next-line".len()..rest.len()]
  } else if rest.starts_with("-file") {
    scope = "file"
    rest = rest["-file".len()..rest.len()]
  }
  if rest.len() > 0 && (rest[0].is_alpha() || rest[0].is_digit() || rest[0] == '-' || rest[0] == '_') {
    return none  // `sift:ignored`, `sift:ignore-files`: not a directive
  }
  // Comment closers end the directive.
  for close in ["*/", "-->", r"#}"] {
    match rest.find(close) {
      some(k) => rest = rest[0..k]
      none => {}
    }
  }
  let (head, reason, explicit) = match rest.find("--") {
    some(k) => (rest[0..k], rest[k + 2..rest.len()].trim(), true)
    none => (rest, "", false)
  }
  let toks = head.replace(",", " ").split(" ").map(t => t.trim()).filter(t => t != "")
  var named: [str] = []
  var unknown: [str] = []
  var free: [str] = []
  for t in toks {
    let id_like = t.chars().all(c => id_char(c))
    if free.len() == 0 && id_like && known(t, ids) {
      named.push(t)
    } else if explicit && id_like {
      // Before `--` every word is meant as a rule id.
      unknown.push(t)
    } else {
      free.push(t)
    }
  }
  // No `--`: words that aren't rule ids are the reason (`sift:ignore legacy code`).
  let why = if reason != "" { reason } else { free.join(" ") }
  some((scope, named, unknown, why))
}

/// Every directive in the sources. Comments are read where the language has them (so a
/// string mentioning sift:ignore doesn't count); config files are read whole.
pub fn find(srcs: [model.Source], ids: [str]): [Directive] {
  var out: [Directive] = []
  for s in srcs {
    for i in 0..s.lines.len() {
      let text = if s.lang is model.Config { s.lines[i] } else { s.comments.get(i) else "" }
      if !text.contains("sift:ignore") { continue }
      match parse(text, ids, s.lang is model.Config) {
        some((scope, named, unknown, reason)) => out.push(Directive {
          file: s.path,
          line: i + 1,
          scope,
          rules: named,
          unknown,
          reason,
          hidden: 0,
        })
        none => {}
      }
    }
  }
  out
}

fn covers(d: Directive, f: model.Finding): bool {
  if d.file != f.file { return false }
  let place = match d.scope {
    "file" => true
    "next-line" => f.line == d.line + 1
    _ => f.line == d.line
  }
  place && (d.rules.len() == 0 && d.unknown.len() == 0 || d.rules.any(r => names(r, f.rule)))
}

fn finding(src: model.Source?, d: Directive, rule: str, sev: model.Sev, msg: str): model.Finding {
  let snippet = match src {
    some(s) => (s.lines.get(d.line - 1) else "").trim()
    none => ""
  }
  model.Finding {
    rule,
    category: model.Debt,
    sev,
    file: d.file,
    line: d.line,
    message: msg,
    snippet,
    effort: 2,
  }
}

/// Applies the directives: the findings left, the directives with their counts, and findings
/// about the directives themselves (unused, unknown rules, and with `need_reason` missing reasons).
pub fn apply(
  findings: [model.Finding],
  srcs: [model.Source],
  ids: [str],
  need_reason: bool,
): ([model.Finding], [Directive], [model.Finding]) {
  var ds = find(srcs, ids)
  if ds.len() == 0 { return (findings, [], []) }
  var by_file: {str: [int]} = {}
  for k, d in ds {
    var xs = by_file.get(d.file) else []
    xs.push(k)
    by_file[d.file] = xs
  }
  var kept: [model.Finding] = []
  for f in findings {
    var hit = false
    for k in (by_file.get(f.file) else []) {
      if covers(ds[k], f) {
        ds[k].hidden += 1
        hit = true
      }
    }
    if !hit { kept.push(f) }
  }
  var by_path: {str: model.Source} = {}
  for s in srcs { by_path[s.path] = s }
  var notes: [model.Finding] = []
  for d in ds {
    let src = by_path.get(d.file)
    if d.unknown.len() > 0 {
      notes.push(
        finding(
          src,
          d,
          "unknown-suppression",
          model.Low,
          "sift:ignore names unknown rule(s) {d.unknown.map(u => "`{u}`").join(", ")}; check the id with `sift --list`",
        ),
      )
    } else if d.hidden == 0 {
      let what = if d.rules.len() == 0 { "" } else { " {d.rules.join(", ")}" }
      notes.push(
        finding(
          src,
          d,
          "unused-suppression",
          model.Low,
          "sift:ignore-{d.scope}{what} hides nothing; remove it".replace("ignore-line", "ignore"),
        ),
      )
    } else if need_reason && d.reason == "" {
      notes.push(
        finding(
          src,
          d,
          "suppression-no-reason",
          model.Low,
          "sift:ignore without a reason; add one after `--`",
        ),
      )
    }
  }
  (kept, ds, notes)
}

let IDS = ["py-eval", "py-exec", "secret-aws-key", "secret-private-key", "complexity"]

test "directives parse" {
  assert parse("sift:ignore", IDS, false) == some(("line", [], [], ""))
  assert parse(" sift:ignore py-eval -- constant input", IDS, false) ==
    some(("line", ["py-eval"], [], "constant input"))
  assert parse("sift:ignore-next-line secret-*, py-exec", IDS, false) ==
    some(("next-line", ["secret-*", "py-exec"], [], ""))
  assert parse("sift:ignore-file", IDS, false) == some(("file", [], [], ""))
  assert parse("sift:ignore legacy code", IDS, false) == some(("line", [], [], "legacy code"))
  assert parse("sift:ignore py-evl -- typo", IDS, false) == some(("line", [], ["py-evl"], "typo"))
  assert parse("mentions sift:ignore in prose", IDS, false) == none
  assert parse("sift:ignored", IDS, false) == none
  assert parse("/ sift:ignore", IDS, false) == some(("line", [], [], ""))
  assert parse("key: x  # sift:ignore", IDS, true) == some(("line", [], [], ""))
  assert parse("note: sift:ignore", IDS, true) == none
  assert parse("sift:ignore complexity */", IDS, false) == some(("line", ["complexity"], [], ""))
}

fn src(path: str, lines: [str], comments: [str]): model.Source = model.Source {
  path,
  lang: model.Python,
  lines,
  code: lines,
  comments,
  tests: lines.map(_ => false),
}

fn hit(rule: str, line: int): model.Finding = model.Finding {
  rule,
  category: model.Security,
  sev: model.High,
  file: "a.py",
  line,
  message: "m",
  snippet: "",
  effort: 1,
}

test "only the named rules are hidden, and unused comments are reported" {
  let s = src(
    "a.py",
    ["x", "y", "z", "w"],
    ["sift:ignore py-eval -- ok", "sift:ignore-next-line", "", "sift:ignore py-exec"],
  )
  let (kept, ds, notes) = apply(
    [hit("py-eval", 1), hit("py-exec", 1), hit("complexity", 3)],
    [s],
    IDS,
    false,
  )
  assert kept.map(f => f.rule) == ["py-exec"]
  assert ds.map(d => d.hidden) == [1, 1, 0]
  assert notes.map(n => (n.rule, n.line)) == [("unused-suppression", 4)]
}

test "reasons can be required" {
  let s = src("a.py", ["x"], ["sift:ignore py-eval"])
  let (_, _, notes) = apply([hit("py-eval", 1)], [s], IDS, true)
  assert notes.map(n => n.rule) == ["suppression-no-reason"]
}
