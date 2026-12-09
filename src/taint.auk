/// A light data-flow check for injection findings (shell commands, SQL, eval, XSS,
/// deserialization): which values reach the flagged call, and where they come from.
///
/// It reads the flagged call's arguments (and any `{x}`, `${x}` or `#{x}` interpolated into
/// its strings) and looks each name up in the enclosing function:
///   - a parameter, or something read from request input, argv, stdin or the environment:
///     the finding stays and says so (`cmd` is a parameter);
///   - only literals and UPPER_CASE constants: the finding drops to low, since no input
///     can reach the call;
///   - anything else (a call's result, a value from elsewhere): the finding stays as it is.
/// It's a heuristic: one function, straight-line assignments, no aliasing.

/// CWE ids of the rules it applies to: input reaching a dangerous call.
let INJECTION = [
  "CWE-78",
  "CWE-77",
  "CWE-89",
  "CWE-90",
  "CWE-94",
  "CWE-95",
  "CWE-79",
  "CWE-502",
  "CWE-22",
  "CWE-73",
  "CWE-611",
  "CWE-643",
  "CWE-917",
  "CWE-918",
  "CWE-1336",
]

/// Names that hold outside input wherever they appear.
let INPUT = [
  "request",
  "req",
  "params",
  "query",
  "body",
  "form",
  "argv",
  "args",
  "input",
  "raw_input",
  "stdin",
  "environ",
  "getenv",
  "event",
  "payload",
  "cookies",
  "headers",
  "_GET",
  "_POST",
  "_REQUEST",
  "_COOKIE",
  "_SERVER",
  "user_input",
]

/// Calls that only convert or format their arguments (which are checked themselves).
let PURE_CALLS = [
  "str",
  "int",
  "float",
  "len",
  "repr",
  "String",
  "format",
  "Sprintf",
  "sprintf",
  "Itoa",
  "toString",
  "valueOf",
  "join",
  "to_string",
  "concat",
]

let KEYWORDS = [
  "True",
  "False",
  "None",
  "true",
  "false",
  "null",
  "nil",
  "undefined",
  "self",
  "this",
  "new",
  "await",
  "return",
  "let",
  "var",
  "const",
  "val",
  "mut",
  "in",
  "not",
  "and",
  "or",
  "is",
  "if",
  "else",
  "as",
  "typeof",
  "lambda",
  "fn",
  "func",
  "def",
  "f",
  "r",
  "b",
  "u",
  "rb",
  "fr",
]

pub enum Origin { Input(name: str, why: str), Constant, Unknown }

fn ident_start(c: char): bool = c.is_alpha() || c == '_'
fn ident_char(c: char): bool = c.is_alpha() || c.is_digit() || c == '_'

/// An identifier chain in code: `req.query.id`, `os.system`, `Command::new`.
struct Chain { names: [str], call: bool, assigned: bool }

/// The chains in a piece of code (comments and string contents already removed).
fn chains(code: str): [Chain] {
  let cs = code.chars()
  var out: [Chain] = []
  var i = 0
  while i < cs.len() {
    let c = cs[i]
    let prev = if i > 0 { cs[i - 1] } else { ' ' }
    if !ident_start(c) || ident_char(prev) {
      i += 1
      continue
    }
    // A chain: names joined by `.`, `::` or `->`.
    var names: [str] = []
    loop {
      var w: [char] = []
      while i < cs.len() && ident_char(cs[i]) {
        w.push(cs[i])
        i += 1
      }
      names.push(str(w))
      var j = i
      while j < cs.len() && cs[j] == ' ' { j += 1 }
      if j < cs.len() && cs[j] == '.' && j + 1 < cs.len() && ident_start(cs[j + 1]) {
        i = j + 1
      } else if j + 2 < cs.len() &&
        ((cs[j] == ':' && cs[j + 1] == ':') || (cs[j] == '-' && cs[j + 1] == '>')) &&
        ident_start(cs[j + 2]) {
        i = j + 2
      } else {
        break
      }
    }
    var j = i
    while j < cs.len() && cs[j] == ' ' { j += 1 }
    let next = if j < cs.len() { cs[j] } else { ' ' }
    let next2 = if j + 1 < cs.len() { cs[j + 1] } else { ' ' }
    let call = next == '(' || (next == '!' && next2 == '(')
    let assigned = (next == '=' && next2 != '=') || (next == ':' && next2 == '=')
    // `$x` (PHP, shell) and `obj.x` after a `)`: keep only plain starts.
    out.push(Chain { names, call, assigned })
  }
  out
}

/// Names interpolated into string literals in raw text: `{x}`, `${x}`, `#{x}`, `{x.y}`.
fn interpolated(raw: str): [str] {
  let cs = raw.chars()
  var out: [str] = []
  for i in 0..cs.len() {
    if cs[i] != '{' { continue }
    var j = i + 1
    while j < cs.len() && cs[j] == ' ' { j += 1 }
    var w: [char] = []
    while j < cs.len() && ident_char(cs[j]) {
      w.push(cs[j])
      j += 1
    }
    if w.len() > 0 && ident_start(w[0]) { out.push(str(w)) }
  }
  // PHP and shell variables: $name
  for i in 0..cs.len() {
    if cs[i] != '$' { continue }
    var j = i + 1
    var w: [char] = []
    while j < cs.len() && ident_char(cs[j]) {
      w.push(cs[j])
      j += 1
    }
    if w.len() > 0 && ident_start(w[0]) { out.push(str(w)) }
  }
  out.unique()
}

/// The flagged call's argument text from line `at` (0-based): everything after the first
/// call's `(` on the line, continued over following lines until the parentheses balance.
fn call_args(lines: [str], at: int): str {
  let first = lines[at]
  let k = first.find("(") else { return "" }
  var depth = 0
  var out: [char] = []
  var i = at
  var started = false
  while i < lines.len() && i < at + 8 {
    let cs = lines[i].chars()
    let from = if i == at { k } else { 0 }
    for c in cs[from..cs.len()] {
      if c == '(' { depth += 1 }
      if c == ')' { depth -= 1 }
      if started { out.push(c) }
      started = true
    }
    if depth <= 0 { break }
    out.push(' ')
    i += 1
  }
  str(out)
}

fn is_const_name(n: str): bool =
  n.len() >= 2 && n.chars().all(c => c.is_digit() || c == '_' || (c.is_alpha() && c == c.upper())) &&
    n.chars().any(c => c.is_alpha())

/// Whether a right-hand side (code with string contents blanked, and its raw text) is a
/// literal: a string with nothing interpolated, a number, a boolean, a list of those.
fn literal(code: str, raw: str): bool {
  let t = code.trim().trim_end_matches_semicolon()
  if t == "" { return false }
  if raw.contains(r"{") && (raw.contains("\"") || raw.contains("'") || raw.contains("`")) &&
    interpolated(raw).len() > 0 {
    return false
  }
  let ok_chars = t.chars().all(
    c => c == '"' || c == '\'' || c == '`' || c == ' ' || c == ',' || c == '[' || c == ']' ||
      c == '(' || c == ')' || c == '+' || c == '.' || c == '-' || c.is_digit(),
  )
  let words = chains(t).map(ch => ch.names[0])
  ok_chars || words.all(w => ["True", "False", "true", "false", "f", "r", "b", "u"].contains(w) || is_const_name(w))
}

fn trim_end_matches_semicolon(s: str): str = s.strip_suffix(";") else s

/// The parameter names of the function starting at line `start` (all identifiers in its
/// parameter list: names and types alike, which is harmless here).
fn params_of(code: [str], start: int): [str] {
  let (text, _) = funcs.paren_span(code, start)
  chains(text).map(ch => ch.names[0]).filter(n => !KEYWORDS.contains(n))
}

/// Where `name`'s value comes from at line `at`, looking back to `from` (the function's first
/// line, or the top of the file).
fn origin_of(name: str, src: model.Source, from: int, at: int, params: [str]): Origin {
  if INPUT.contains(name) { return Input(name, "request or program input") }
  if is_const_name(name) { return Constant }
  // The latest assignment before the line.
  var i = at - 1
  while i >= from {
    let code = src.code[i]
    match code.find(name) {
      some(_) => {
        for ch in chains(code) {
          if ch.names.len() == 1 && ch.names[0] == name && ch.assigned {
            let eq = code.find("=") else { break }
            let rhs_code = code[eq + 1..code.len()]
            let raw = src.lines[i]
            let rhs_raw = match raw.find("=") {
              some(k) => raw[k + 1..raw.len()]
              none => raw
            }
            if literal(rhs_code, rhs_raw) { return Constant }
            for c2 in chains(rhs_code) {
              if INPUT.contains(c2.names[0]) || c2.names.any(n => INPUT.contains(n)) {
                return Input(name, "set from `{c2.names.join(".")}`")
              }
              if params.contains(c2.names[0]) && !c2.call {
                return Input(name, "built from parameter `{c2.names[0]}`")
              }
            }
            for v in interpolated(rhs_raw) {
              if INPUT.contains(v) { return Input(name, "set from `{v}`") }
              if params.contains(v) { return Input(name, "built from parameter `{v}`") }
            }
            return Unknown
          }
        }
      }
      none => {}
    }
    i -= 1
  }
  if params.contains(name) { return Input(name, "a parameter") }
  Unknown
}

/// The verdict for one flagged line: the strongest origin of what reaches the call.
pub fn trace(src: model.Source, line: int, fns: [model.Func]): Origin {
  let at = line - 1
  if at < 0 || at >= src.code.len() { return Unknown }
  let code_args = call_args(src.code, at)
  let raw_args = call_args(src.lines, at)
  let f = fns.filter(f => f.start <= at && at <= f.end).sort_by(f => f.start - f.end).first()
  let (from, params) = match f {
    some(fn_) => (fn_.start + 1, params_of(src.code, fn_.start))
    none => (0, [])
  }
  var names: [str] = []
  var calls: [str] = []
  for ch in chains(code_args) {
    let base = ch.names[0]
    if KEYWORDS.contains(base) && ch.names.len() == 1 { continue }
    if ch.assigned { continue }  // keyword argument: shell=True
    if ch.call {
      if ch.names.any(n => INPUT.contains(n)) { return Input(base, "request or program input") }
      let last = ch.names.last() else base
      if !PURE_CALLS.contains(last) { calls.push(ch.names.join(".")) }
    } else {
      names.push(base)
    }
  }
  names = (names + interpolated(raw_args)).filter(n => !KEYWORDS.contains(n)).unique()
  var unknown = calls.len() > 0
  for n in names {
    match origin_of(n, src, from, at, params) {
      Input(x, why) => return Input(x, why)
      Unknown => unknown = true
      Constant => {}
    }
  }
  if unknown || (names.len() == 0 && raw_args.trim() == "") { Unknown } else { Constant }
}

/// Re-grades injection findings by what reaches the call (see the top of this file).
pub fn adjust(
  src: model.Source,
  found: [model.Finding],
  fns: [model.Func],
  cwe_of: (str) => str,
): [model.Finding] {
  found.map(f => {
    if f.category != model.Security || f.line <= 0 || !INJECTION.contains(cwe_of(f.rule)) {
      return f
    }
    match trace(src, f.line, fns) {
      Input(name, why) => model.Finding { message: note(f.message, "`{name}` is {why}"), ..f }
      Constant => if f.sev.rank() > model.Low.rank() {
        model.Finding { sev: model.Low, message: note(f.message, "only constants reach it here"), ..f }
      } else {
        f
      }
      Unknown => f
    }
  })
}

/// Adds a note to a "problem; fix" message, after the problem.
fn note(m: str, n: str): str = match m.find("; ") {
  some(k) => "{m[0..k]} ({n}){m[k..m.len()]}"
  none => "{m} ({n})"
}

fn py(text: str): model.Source = walk.from_text("a.py", "a.py", text, [])
fn js(text: str): model.Source = walk.from_text("a.js", "a.js", text, [])

fn verdict(src: model.Source, line: int): str = match trace(src, line, funcs.find(src)) {
  Input(n, _) => "input:{n}"
  Constant => "constant"
  Unknown => "unknown"
}

test "constants, parameters and input" {
  let s = py(
    r"""
import os, subprocess
TABLE = "users"
def run(cmd):
    os.system("ls " + cmd)
    os.system("ls -la")
    subprocess.call(["make", "build"], shell=True)
    cursor.execute(f"SELECT * FROM {TABLE}")
    q = f"SELECT * FROM users WHERE id = {cmd}"
    cursor.execute(q)
    sql = "SELECT 1"
    cursor.execute(sql)
    os.system(build_command())
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
""",
  )
  assert verdict(s, 4) == "input:cmd"
  assert verdict(s, 5) == "constant"
  assert verdict(s, 6) == "constant"
  assert verdict(s, 7) == "constant"
  assert verdict(s, 9) == "input:q"
  assert verdict(s, 11) == "constant"
  assert verdict(s, 12) == "unknown"
  assert verdict(s, 13) == "unknown"
}

test "request input in JavaScript" {
  let s = js(
    r"""
app.get('/x', (req, res) => {
  exec('ping ' + req.query.host, (err, out) => res.send(out));
  db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);
  exec('git status');
});
""",
  )
  assert verdict(s, 2) == "input:req"
  assert verdict(s, 3) == "input:req"
  assert verdict(s, 4) == "constant"
}

test "notes go after the problem" {
  assert note("eval() runs code; use a parser", "x") == "eval() runs code (x); use a parser"
  assert note("eval() runs code", "x") == "eval() runs code (x)"
}
