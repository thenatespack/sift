/// Dead code: private functions that nothing in the scanned files mentions. Only functions
/// that can't be called from outside are considered, by each language's own rules:
///   Python `_name` · JavaScript/TypeScript functions not exported · Auk `fn` without `pub` ·
///   Rust free `fn` without `pub` · Go lowercase free functions · Java, C#, Kotlin `private` ·
///   C/C++ `static` · Swift and PHP `private` · Elixir `defp`.
/// A name used anywhere else, even in a string or a comment, counts as used: reflection and
/// callbacks by name are common, and a false "delete this" is worse than a missed one.

/// The words of a line: identifiers and keywords.
fn words(s: str): [str] {
  var out: [str] = []
  var w: [char] = []
  for c in s.chars() {
    if c.is_alpha() || c.is_digit() || c == '_' || c == '$' {
      w.push(c)
    } else if w.len() > 0 {
      out.push(str(w))
      w = []
    }
  }
  if w.len() > 0 { out.push(str(w)) }
  out
}

fn indent_of(s: str): int = s.len() - s.trim_start().len()

/// Whether the function defined on `line` (its raw text, and the code line before it) can only
/// be called from inside its own module or file.
pub fn private(lang: model.Lang, name: str, line: str, before: str, all: [str]): bool {
  let t = line.trim()
  let top = indent_of(line) == 0
  match lang {
    Python => name.starts_with("_") && !name.starts_with("__") && !before.trim().starts_with("@")
    JavaScript | TypeScript =>
      top &&
        (t.starts_with("function ") || t.starts_with("async function ") ||
          ((t.starts_with("const ") || t.starts_with("let ")) && t.contains("=>"))) &&
        !all.any(l => l.contains("module.exports") || l.contains("exports.")) &&
        !before.trim().starts_with("@")
    Auk => top && t.starts_with("fn ") && name != "main"
    Rust =>
      top &&
        ["fn ", "async fn ", "const fn ", "unsafe fn "].any(p => t.starts_with(p)) &&
        name != "main" &&
        !before.trim().starts_with("#[")
    Custom(sp) => match sp.name {
      "Go" => top && t.starts_with("func " + name) && name[0].is_alpha() && name[0] == name[0].lower() &&
        name != "main" && name != "init"
      "Java" | "C#" | "Kotlin" | "Swift" | "PHP" =>
        (t.starts_with("private ") || t.contains(" private ")) && !before.trim().starts_with("@") &&
          !before.trim().starts_with("[")
      "C" | "C++" => top && t.starts_with("static ")
      "Elixir" => t.starts_with("defp ") || t.starts_with("defmacrop ")
      _ => false
    }
    Config => false
  }
}

/// Unused private functions across the scanned files. `fns` holds each source's functions.
pub fn find(srcs: [model.Source], fns: [[model.Func]]): [model.Finding] {
  // How often each word appears anywhere, raw text included (strings, comments).
  var seen: {str: int} = {}
  for s in srcs {
    for l in s.lines {
      for w in words(l) { seen[w] = (seen.get(w) else 0) + 1 }
    }
  }
  var out: [model.Finding] = []
  for k, s in srcs {
    if s.lang is model.Config { continue }
    for f in (fns.get(k) else []) {
      if f.start >= s.lines.len() || (s.tests.get(f.start) else false) { continue }
      let name = f.name
      if name.len() < 2 || !name.chars().all(c => c.is_alpha() || c.is_digit() || c == '_') {
        continue
      }
      let line = s.lines[f.start]
      let before = if f.start > 0 { s.lines[f.start - 1] } else { "" }
      if !private(s.lang, name, line, before, s.lines) { continue }
      // Its own definition mentions it once (a signature over several lines, once too).
      let own = words(line).filter(w => w == name).len()
      if (seen.get(name) else 0) > own { continue }
      out.push(model.Finding {
        rule: "dead-code",
        category: model.Debt,
        sev: model.Low,
        file: s.path,
        line: f.start + 1,
        message: "Function `{name}` is never used; delete it (version control remembers)",
        snippet: line.trim(),
        effort: 5 + (f.end - f.start) / 10,
      })
    }
  }
  out
}

fn load(name: str, text: str): model.Source = walk.from_text(name, name, text, ext.builtin().langs)

test "unused private functions" {
  let a = load(
    "a.py",
    r"""
def _used():
    return 1

def _unused():
    return 2

def public():
    return _used()

@app.route("/x")
def _handler():
    return 3
""",
  )
  let b = load(
    "b.go",
    r"""
package b

func helper() int { return 1 }
func Exported() int { return 2 }
func caller() int { return other() }
func other() int { return 3 }
""",
  )
  let found = find([a, b], [funcs.find(a), funcs.find(b)])
  assert found.map(f => "{f.file}:{f.message.split("`")[1]}") == ["a.py:_unused", "b.go:helper", "b.go:caller"]
}

test "a mention elsewhere counts as a use" {
  let a = load("a.py", "def _cb():\n    return 1\n")
  let b = load("b.py", "HANDLERS = {{\"x\": \"_cb\"}}\n")
  assert find([a, b], [funcs.find(a), funcs.find(b)]).len() == 0
}
