/// Finds functions in scrubbed code and measures them: length, parameters, cyclomatic
/// complexity and nesting depth. Heuristic, not a full parser, but tuned per language.

/// Identifier-like words of a line, in order.
pub fn words(s: str): [str] {
  var out: [str] = []
  var cur: [char] = []
  for c in s.chars() {
    if c.is_alpha() || c.is_digit() || c == '_' {
      cur.push(c)
    } else if cur.len() > 0 {
      out.push(str(cur))
      cur = []
    }
  }
  if cur.len() > 0 { out.push(str(cur)) }
  out
}

fn count(s: str, sub: str): int = s.split(sub).len() - 1

fn indent(s: str): int {
  var n = 0
  for c in s.chars() {
    if c == ' ' { n += 1 } else if c == '\t' { n += 4 } else { break }
  }
  n
}

fn blank(s: str): bool = s.trim() == ""

/// Ternary `?` in JS/TS: not `?.`, `??` or an optional `?:` type.
fn ternaries(s: str): int {
  let cs = s.chars()
  var n = 0
  for i in 0..cs.len() {
    if cs[i] == '?' {
      let prev = if i > 0 { cs[i - 1] } else { ' ' }
      let next = if i + 1 < cs.len() { cs[i + 1] } else { ' ' }
      if next != '.' && next != '?' && next != ':' && prev != '?' { n += 1 }
    }
  }
  n
}

/// Auk match arms: a `=>` outside any parentheses on its line (closures sit inside calls).
fn arms(s: str): int {
  let cs = s.chars()
  var depth = 0
  var n = 0
  for i in 0..cs.len() {
    let c = cs[i]
    if c == '(' || c == '[' {
      depth += 1
    } else if c == ')' || c == ']' {
      depth -= 1
    } else if c == '=' && i + 1 < cs.len() && cs[i + 1] == '>' && depth <= 0 {
      n += 1
    }
  }
  n
}

/// Decision points on one line of code.
pub fn decisions(s: str, lang: model.Lang): int {
  let ws = words(s)
  match lang {
    Python => ws.filter(
      w => ["if", "elif", "for", "while", "except", "and", "or", "case"].contains(w),
    ).len()
    JavaScript | TypeScript => ws.filter(
      w => ["if", "for", "while", "case", "catch"].contains(w),
    ).len() +
      count(s, "&&") +
      count(s, "||") +
      count(s, "??") +
      ternaries(s)
    Auk => ws.filter(w => ["if", "for", "while", "loop", "when", "catch"].contains(w)).len() +
      count(s, "&&") +
      count(s, "||") +
      arms(s)
    Rust => ws.filter(w => ["if", "for", "while", "loop"].contains(w)).len() +
      count(s, "&&") +
      count(s, "||") +
      arms(s)
    // Extension languages: keywords count as words, operators as substrings.
    Custom(sp) => ws.filter(w => sp.decisions.contains(w)).len() +
      sp.decisions.filter(d => !words(d).contains(d)).map(d => count(s, d)).sum()
    Config => 0
  }
}

/// Counts top-level comma-separated parameters in a parameter list's text.
fn param_count(text: str, lang: model.Lang): int {
  var depth = 0
  var parts: [str] = []
  var cur: [char] = []
  for c in text.chars() {
    if c == '(' || c == '[' || c == '{' || c == '<' { depth += 1 }
    if c == ')' || c == ']' || c == '}' || c == '>' { depth -= 1 }
    if c == ',' && depth == 0 {
      parts.push(str(cur).trim())
      cur = []
    } else {
      cur.push(c)
    }
  }
  parts.push(str(cur).trim())
  let skip = if lang is model.Python {
    ["self", "cls", "*", "/", ""]
  } else if lang is model.Rust {
    ["self", "&self", "&mut self", "mut self", ""]
  } else {
    match lang {
      Custom(sp) => sp.self_params + [""]
      _ => [""]
    }
  }
  parts.filter(p => {
    let head = p.split(":").first() else p
    !skip.contains(head.split("=").first()?.trim() else "")
  }).len()
}

/// The text between the `(` at or after (line, col) and its matching `)`, possibly spanning
/// lines; returns (text, line index of the `)`).
pub fn paren_span(code: [str], line: int): (str, int) {
  var depth = 0
  var started = false
  var out: [char] = []
  var i = line
  while i < code.len() && i < line + 40 {
    for c in code[i].chars() {
      if c == '(' {
        depth += 1
        if depth == 1 && !started {
          started = true
          continue
        }
      }
      if c == ')' {
        depth -= 1
        if depth == 0 && started { return (str(out), i) }
      }
      if started { out.push(c) }
    }
    if started { out.push(' ') }
    i += 1
  }
  (str(out), line)
}

/// From `line`, the brace body's end: the line where depth returns to zero after the first
/// `{` (on `line` or later). Returns (end line, max depth, found). `skip_first` skips one
/// whole `{...}` group first: a map return type right after `):`.
fn brace_body(code: [str], line: int, skip_first: bool): (int, int, bool) {
  var depth = 0
  var max_depth = 0
  var opened = false
  var skipping = skip_first
  var i = line
  while i < code.len() {
    for c in code[i].chars() {
      if skipping {
        if c == '{' {
          depth += 1
        } else if c == '}' {
          depth -= 1
          if depth == 0 { skipping = false }
        }
      } else if c == '{' {
        depth += 1
        opened = true
        if depth > max_depth { max_depth = depth }
      } else if c == '}' {
        depth -= 1
        if opened && depth == 0 { return (i, max_depth, true) }
      }
    }
    if !opened && i > line + 6 { return (line, 0, false) }
    i += 1
  }
  (code.len() - 1, max_depth, opened)
}

fn after_paren(s: str): str {
  let i = s.find(")") else { return "" }
  s[i + 1..s.len()]
}

fn name_before_paren(s: str): str {
  let i = s.find("(") else { return "" }
  let ws = words(s[0..i])
  ws.last() else ""
}

fn measure(
  src: model.Source,
  name: str,
  start: int,
  end: int,
  params: int,
  depth: int,
): model.Func {
  var cx = 1
  for i in start..=end {
    if i < src.code.len() { cx += decisions(src.code[i], src.lang) }
  }
  model.Func { name, start, end, params, complexity: cx, depth }
}

fn python_sig(t: str): str? = if t.starts_with("def ") || t.starts_with("async def ") {
  some(name_before_paren(t))
} else {
  none
}

/// Functions whose body is the indented block under the signature (Python and the like).
fn indented(src: model.Source, is_sig: (str) => str?): [model.Func] {
  let code = src.code
  var out: [model.Func] = []
  for i in 0..code.len() {
    let t = code[i].trim()
    match is_sig(t) {
      none => {}
      some(name) => {
        let base = indent(code[i])
        let (ptext, sig_end) = if t.contains("(") { paren_span(code, i) } else { ("", i) }
        var end = sig_end
        var max_ind = base
        var unit = 0  // the indent step: the body's first level (4 in Python, 2 in Ruby/Elixir)
        var j = sig_end + 1
        while j < code.len() {
          if !blank(code[j]) {
            let ind = indent(code[j])
            if ind <= base { break }
            if ind > max_ind { max_ind = ind }
            if unit == 0 || ind - base < unit { unit = ind - base }
            end = j
          }
          j += 1
        }
        let depth = if unit > 0 && max_ind > base + unit { (max_ind - base) / unit - 1 } else { 0 }
        // The def line itself counts no decisions; measure from the body.
        var f = measure(src, name, sig_end + 1, end, param_count(ptext, src.lang), depth)
        out.push(model.Func { start: i, ..f })
      }
    }
  }
  out
}

let JS_NOT_FUNCS = [
  "if",
  "for",
  "while",
  "switch",
  "catch",
  "function",
  "return",
  "with",
  "else",
  "do",
  "typeof",
  "new",
  "await",
  "super",
]

let JS_MODIFIERS = [
  "static",
  "async",
  "get",
  "set",
  "public",
  "private",
  "protected",
  "readonly",
  "override",
  "abstract",
]

/// A class/object method head: `[modifiers] name(params) [: Type] {` and nothing else.
fn js_method(t: str): str? {
  if !t.ends_with(r"{") || t.starts_with(r"}") { return none }
  let open = t.find("(") else { return none }
  let pre = t[0..open].trim()
  if !pre.chars().all(
    c => c.is_alpha() || c.is_digit() || c == '_' || c == '$' || c == '#' || c == '*' || c == ' ',
  ) {
    return none
  }
  let ws = words(pre)
  let n = ws.last() else { return none }
  if JS_NOT_FUNCS.contains(n) || !ws.take(ws.len() - 1).all(w => JS_MODIFIERS.contains(w)) {
    return none
  }
  // After the last `)`: nothing, or a TypeScript return type.
  let head = t[0..t.len() - 1].trim()
  let tail = (head.split(")").last() else "").trim()
  if tail == "" || (tail.starts_with(":") && !tail.contains("(")) { some(n) } else { none }
}

/// The function name a JS/TS line declares, if any.
fn js_func_name(t: str): str? {
  let ws = words(t)
  if ws.len() == 0 { return none }
  match ws.find_index(w => w == "function") {
    some(k) => {
      // function name(  /  const name = function(  /  .then(function (x) {
      if t.contains("function*") || t.contains("function (") || t.contains("function(") {
        match ws.find_index(w => w == "const" || w == "let" || w == "var") {
          some(e) => return ws.get(e + 1)
          none => return some("<anonymous>")
        }
      }
      return ws.get(k + 1)
    }
    none => {}
  }
  // const name = (args) => {   /  const name = async x => {   (expression bodies don't count)
  if t.contains(r"=> {") &&
    (t.starts_with("const ") ||
      t.starts_with("let ") ||
      t.starts_with("var ") ||
      t.starts_with("export ")) {
    let e = ws.find_index(w => w == "const" || w == "let" || w == "var") else { return none }
    return ws.get(e + 1)
  }
  js_method(t)
}

fn braced(src: model.Source, is_sig: (str) => str?): [model.Func] {
  let code = src.code
  var out: [model.Func] = []
  for i in 0..code.len() {
    let t = code[i].trim()
    let name = is_sig(t) else { continue }
    // An arrow function with a bare parameter (`x => {`) has no parentheses to read.
    let arrow = t.find("=>")
    let js = src.lang is model.JavaScript || src.lang is model.TypeScript
    let bare = match arrow {
      some(a) => js && !t[0..a].contains("(")
      none => false
    }
    let (ptext, sig_end) = if bare { ("x", i) } else { paren_span(code, i) }
    // Auk one-liners: `fn f(x: int): int = x * 2` have no brace body.
    let rest = after_paren(code[sig_end])
    if src.lang is model.Auk && rest.contains("=") && !rest.contains(r"{") {
      var end = sig_end
      var j = sig_end + 1
      while j < code.len() && !blank(code[j]) && indent(code[j]) > indent(code[i]) {
        end = j
        j += 1
      }
      out.push(measure(src, name, i, end, param_count(ptext, src.lang), 0))
      continue
    }
    // A map return type `: {K: V}` comes before the body brace; skip that group.
    let declares = src.lang is model.Rust || src.lang is model.Custom(_)
    if declares && declaration_only(code, sig_end) { continue }
    let skip = src.lang is model.Auk && rest.trim().starts_with(r": {")
    let (end, depth, ok) = brace_body(code, sig_end, skip)
    if !ok { continue }
    let p = param_count(ptext, src.lang)
    var f = measure(src, name, i, end, p, if depth > 0 { depth - 1 } else { 0 })
    out.push(f)
  }
  out
}

fn auk_sig(t: str): str? {
  let ws = words(t)
  let k = ws.find_index(w => w == "fn") else { return none }
  if ws.take(k).any(w => !["pub", "async"].contains(w)) { return none }
  ws.get(k + 1)
}

let RUST_MODIFIERS =
  ["pub", "crate", "super", "self", "in", "async", "const", "unsafe", "extern", "default"]

fn rust_sig(t: str): str? {
  let ws = words(t)
  let k = ws.find_index(w => w == "fn") else { return none }
  if ws.take(k).any(w => !RUST_MODIFIERS.contains(w)) { return none }
  ws.get(k + 1)
}

/// Rust trait methods may be declarations only (`fn f(&self);`): a `;` before any `{`.
fn declaration_only(code: [str], from: int): bool {
  var i = from
  while i < code.len() && i < from + 8 {
    for c in code[i].chars() {
      if c == '{' { return false }
      if c == ';' { return true }
    }
    i += 1
  }
  false
}

/// An extension language's functions: its pattern finds signatures, its body style finds ends.
fn custom(src: model.Source, sp: model.LangSpec): [model.Func] {
  if sp.fn_pattern == "" { return [] }
  let re = regex.regex(sp.fn_pattern) else { return [] }
  // Control keywords look like calls with blocks (`if (x) {`); they are never function names.
  let keywords = [
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "else",
    "do",
    "try",
    "new",
    "throw",
    "select",
    "case",
  ]
  // `def name`/`def name do` (Ruby, Elixir) and `defp f(x), do: x` are definitions even
  // without parentheses or with a `,` after them.
  let def_head = (t: str) => ["def ", "defp ", "defmacro ", "defmacrop ", "defguard ", "defguardp "].any(
    k => t.starts_with(k),
  )
  let is_sig = (t: str) => if def_head(t) {
    match re.captures(t) {
      some(caps) => match caps.get(sp.fn_group) {
        some(some(n)) => some(n)
        _ => none
      }
      none => none
    }
  } else if !t.contains("(") || t.ends_with(";") {
    // Cheap prefilter: a definition head has a `(` and isn't a finished statement.
    none
  } else if after_paren(t).trim().starts_with(",") || after_paren(t).trim().starts_with(")") {
    // `f(a), g(b)` and `f(a))`: calls inside an expression or a table, not a definition.
    none
  } else {
    match re.captures(t) {
      some(caps) => match caps.get(sp.fn_group) {
        some(some(raw)) => {
          // A capture may hold a keyword too ("func name", "name ()"): keep the last word.
          let n = raw
            .replace("(", " ")
            .replace(")", " ")
            .split(" ")
            .filter(w => w != "" && !["func", "function", "fn", "def"].contains(w))
            .last() else raw
          if keywords.contains(n) { none } else { some(n) }
        }
        _ => none
      }
      none => none
    }
  }
  if sp.body == "indent" { indented(src, is_sig) } else { braced(src, is_sig) }
}

/// Every function found in a source file.
pub fn find(src: model.Source): [model.Func] = match src.lang {
  Python => indented(src, python_sig)
  JavaScript | TypeScript => braced(src, js_func_name)
  Auk => braced(src, auk_sig)
  Rust => braced(src, rust_sig)
  Custom(sp) => custom(src, sp)
  Config => []
}

test "python function metrics" {
  let lines = [
    "def f(self, a, b=1):",
    "    if a and b:",
    "        for x in a:",
    "            pass",
    "    return 1",
    "",
    "x = 2",
  ]
  let s = scrub.scrub(lines, model.Python)
  let src = model.Source {
    path: "t.py",
    lang: model.Python,
    lines,
    code: s.0,
    comments: s.1,
    tests: [],
  }
  let fs_ = find(src)
  assert fs_.len() == 1
  assert fs_[0].name == "f"
  assert fs_[0].params == 2
  assert fs_[0].complexity == 4
  assert fs_[0].end == 4
  assert fs_[0].depth == 2
}

test "js functions and methods" {
  let lines = [
    r"function a(x, y) {",
    r"  if (x && y) { return 1 }",
    "  return x ? 2 : 3",
    r"}",
    r"const b = (q) => {",
    "  return q?.z ?? 0",
    r"}",
    r"class C {",
    r"  m(p) {",
    r"    while (p) { p-- }",
    r"  }",
    r"}",
  ]
  let s = scrub.scrub(lines, model.JavaScript)
  let src = model.Source {
    path: "t.js",
    lang: model.JavaScript,
    lines,
    code: s.0,
    comments: s.1,
    tests: [],
  }
  let fs_ = find(src)
  assert fs_.map(f => f.name) == ["a", "b", "m"]
  assert fs_[0].complexity == 4
  assert fs_[0].params == 2
  assert fs_[1].complexity == 2
  assert fs_[2].end == 10
}

test "auk functions" {
  let lines = [
    r"pub fn area(s: Shape): float = match s {",
    "  Circle(r) => 3.14 * r * r",
    "  Rect(w, h) => w * h",
    r"}",
    "fn twice(x: int): int = x * 2",
    r"fn go(xs: [int]) {",
    r"  for x in xs.map(v => v + 1) {",
    r"    if x > 2 && x < 9 { print(x) }",
    r"  }",
    r"}",
  ]
  let s = scrub.scrub(lines, model.Auk)
  let src = model.Source {
    path: "t.auk",
    lang: model.Auk,
    lines,
    code: s.0,
    comments: s.1,
    tests: [],
  }
  let fs_ = find(src)
  assert fs_.map(f => f.name) == ["area", "twice", "go"]
  assert fs_[0].complexity == 3
  assert fs_[1].end == 4
  assert fs_[2].complexity == 4
  assert fs_[2].depth == 2
}

test "js lookalikes are not functions" {
  let lines = [
    "const eDef = defs.find(d => d.key === e) || other[e]",
    r"throw Object.assign(new Error(msg), {",
    "  code: 'E',",
    r"})",
    r"const f = async x => {",
    r"  if (x) { return 1 }",
    r"}",
    r"  async exec (args): Promise<void> {",
    "    return 1",
    r"  }",
  ]
  let s = scrub.scrub(lines, model.TypeScript)
  let src = model.Source {
    path: "t.ts",
    lang: model.TypeScript,
    lines,
    code: s.0,
    comments: s.1,
    tests: [],
  }
  let fs_ = find(src)
  assert fs_.map(f => f.name) == ["f", "exec"]
  assert fs_[0].params == 1
  assert fs_[0].end == 6
  assert fs_[1].params == 1
}

test "rust functions" {
  let lines = [
    r"impl<'a> Parser<'a> {",
    r"    pub(crate) fn next(&mut self, n: usize) -> Option<&'a str> {",
    r"        match self.peek() {",
    r"            Some(c) if c == 'x' => None,",
    r"            Some(_) => { if n > 0 && self.ok { return None } None }",
    r"            None => None,",
    r"        }",
    r"    }",
    r"    fn decl(&self) -> u8;",
    r"    fn tiny(x: i32) -> i32 { x * 2 }",
    r"}",
  ]
  let s = scrub.scrub(lines, model.Rust)
  let src = model.Source {
    path: "t.rs",
    lang: model.Rust,
    lines,
    code: s.0,
    comments: s.1,
    tests: [],
  }
  let fs_ = find(src)
  assert fs_.map(f => f.name) == ["next", "tiny"]
  assert fs_[0].params == 1
  assert fs_[0].end == 7
  assert fs_[0].complexity == 7  // 1 + 3 arms + guard if + if + &&
}
