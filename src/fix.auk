/// `sift fix`: automatic fixes for findings with one safe, obvious repair. Each fix works on
/// one line and only when the line looks exactly as expected; anything less clear-cut is left
/// for a person. `sift fix` prints a diff; `--write` changes the files.

pub enum Action { Replace(text: str), Delete }

/// A finding's fix, from the line it's on; none when there's no safe one.
pub fn action(rule: str, line: str): Action? {
  let t = line.trim()
  let code = t.strip_suffix(";") else t
  match rule {
    // Leftover debugging, when the statement is alone on its line.
    "js-debugger" => if code == "debugger" { some(Delete) } else { none }
    "js-console" => if alone_call(code, ["console.log(", "console.debug(", "console.info("]) { some(Delete) } else { none }
    "py-breakpoint" => if ["breakpoint()", "pdb.set_trace()", "import pdb; pdb.set_trace()", "import ipdb; ipdb.set_trace()", "ipdb.set_trace()"].contains(code) {
      some(Delete)
    } else {
      none
    }
    "rs-dbg" => if alone_call(code, ["dbg!("]) { some(Delete) } else { none }
    "ex-iex-pry" => if code == "IEx.pry" || code == "IEx.pry()" || code == "require IEx" || code == "require IEx; IEx.pry" { some(Delete) } else { none }
    // yaml.load(x) and yaml.load(x, Loader=yaml.Loader) -> yaml.safe_load(x).
    "py-yaml-load" => safe_yaml(line)
    // A bare except also catches KeyboardInterrupt and SystemExit.
    "py-bare-except" => if t == "except:" || t.starts_with("except:") {
      let k = line.find("except:") else 0
      some(Replace(line[0..k] + "except Exception:" + line[k + 7..line.len()]))
    } else {
      none
    }
    // `typeof x == "string"`: typeof always gives a string, so === means the same.
    "js-loose-eq" => typeof_eq(line)
    // TLS checks back on.
    "py-tls-off" => if line.contains("verify=False") { some(Replace(line.replace("verify=False", "verify=True"))) } else { none }
    // A sift:ignore that hides nothing: drop the comment (the whole line if that's all it is).
    "unused-suppression" => unused(line)
    _ => none
  }
}

/// The rules `sift fix` can fix (some of their findings, when the line is clear-cut).
pub let FIXABLE = [
  "js-debugger",
  "js-console",
  "py-breakpoint",
  "rs-dbg",
  "ex-iex-pry",
  "py-yaml-load",
  "py-bare-except",
  "js-loose-eq",
  "py-tls-off",
  "unused-suppression",
]

/// One call that is the whole statement: `console.log(a, b)`, balanced, nothing after it.
fn alone_call(code: str, heads: [str]): bool {
  let head = heads.filter(h => code.starts_with(h)).first() else { return false }
  var depth = 0
  var quote = ' '
  for i, c in code.chars() {
    if quote != ' ' {
      if c == quote { quote = ' ' }
      continue
    }
    if c == '"' || c == '\'' || c == '`' {
      quote = c
    } else if c == '(' {
      depth += 1
    } else if c == ')' {
      depth -= 1
      if depth == 0 { return i == code.len() - 1 && head.len() > 0 }
    }
  }
  false
}

fn safe_yaml(line: str): Action? {
  let k = line.find("yaml.load(") else { return none }
  let rest = line[k + 10..line.len()]
  // The first argument, then an optional Loader=..., then the closing parenthesis.
  var depth = 1
  var end = -1
  for i, c in rest.chars() {
    if c == '(' { depth += 1 }
    if c == ')' {
      depth -= 1
      if depth == 0 {
        end = i
        break
      }
    }
  }
  if end < 0 { return none }
  let inner = rest[0..end]
  let parts = inner.split(",").map(p => p.trim())
  let arg = if parts.len() == 1 {
    inner.trim()
  } else if parts.len() == 2 && parts[1].replace(" ", "").starts_with("Loader=") {
    parts[0]
  } else {
    return none
  }
  if arg == "" { return none }
  some(Replace(line[0..k] + "yaml.safe_load({arg})" + rest[end + 1..rest.len()]))
}

fn typeof_eq(line: str): Action? {
  if !line.contains("typeof ") { return none }
  var out = line
  for (a, b) in [(" == \"", " === \""), (" == '", " === '"), (" != \"", " !== \""), (" != '", " !== '")] {
    out = out.replace(a, b)
  }
  if out == line { none } else { some(Replace(out)) }
}

fn unused(line: str): Action? {
  let k = line.find("sift:ignore") else { return none }
  // Back up to the comment marker that opens the directive.
  let before = line[0..k].trim_end()
  for m in ["//", "#", "--", ";", "/*", "<!--"] {
    if before.ends_with(m) {
      let code = before[0..before.len() - m.len()].trim_end()
      return if code.trim() == "" { some(Delete) } else { some(Replace(code)) }
    }
  }
  none
}

/// The file's lines after fixing `found` (its findings), and the findings fixed.
pub fn apply(lines: [str], found: [model.Finding]): ([str], [model.Finding]) {
  let (acts, done) = plan(lines, found)
  (perform(lines, acts), done)
}

/// What to do to which line (0-based), and the findings that fixes.
pub fn plan(lines: [str], found: [model.Finding]): ({int: Action}, [model.Finding]) {
  var acts: {int: Action} = {}
  var done: [model.Finding] = []
  for f in found {
    if f.line <= 0 || f.line > lines.len() || acts.contains(f.line - 1) { continue }
    match action(f.rule, lines[f.line - 1]) {
      some(a) => {
        acts[f.line - 1] = a
        done.push(f)
      }
      none => {}
    }
  }
  (acts, done)
}

pub fn perform(lines: [str], acts: {int: Action}): [str] {
  var out: [str] = []
  for i, l in lines {
    match acts.get(i) {
      some(Replace(t)) => out.push(t)
      some(Delete) => {}
      none => out.push(l)
    }
  }
  out
}

/// A unified diff of the changes, with `ctx` lines of context.
pub fn diff(file: str, lines: [str], acts: {int: Action}, ctx: int): [str] {
  let changed = acts.keys().sort()
  if changed.len() == 0 { return [] }
  var out = ["--- a/{file}", "+++ b/{file}"]
  // Group changes whose context overlaps into hunks.
  var groups: [[int]] = []
  for k in changed {
    match groups.last() {
      some(g) => if k - (g.last() else k) <= ctx * 2 + 1 {
        groups[groups.len() - 1] = g + [k]
        continue
      }
      none => {}
    }
    groups.push([k])
  }
  var shift = 0  // new-file line offset from deletions before this hunk
  for g in groups {
    let from = max(0, g[0] - ctx)
    let to = min(lines.len() - 1, (g.last() else g[0]) + ctx)
    var body: [str] = []
    var old_n = 0
    var new_n = 0
    for i in from..=to {
      match acts.get(i) {
        some(Replace(t)) => {
          body.push("-" + lines[i])
          body.push("+" + t)
          old_n += 1
          new_n += 1
        }
        some(Delete) => {
          body.push("-" + lines[i])
          old_n += 1
        }
        none => {
          body.push(" " + lines[i])
          old_n += 1
          new_n += 1
        }
      }
    }
    out.push("@@ -{from + 1},{old_n} +{from + 1 + shift},{new_n} @@")
    out = out + body
    shift += new_n - old_n
  }
  out
}

fn f(rule: str, line: int): model.Finding =
  model.Finding {
    rule,
    category: model.Smell,
    sev: model.Low,
    file: "a",
    line,
    message: "",
    snippet: "",
    effort: 5,
  }

test "fixes" {
  assert action("js-debugger", "    debugger;") is some(Delete)
  assert action("js-console", "  console.log(\"x)\", y);") is some(Delete)
  assert action("js-console", "  console.log(a); run()") is none
  assert action("js-console", "  const x = console.log(a)") is none
  assert action("py-yaml-load", "cfg = yaml.load(f)") == some(Replace("cfg = yaml.safe_load(f)"))
  assert action("py-yaml-load", "cfg = yaml.load(open(p), Loader=yaml.FullLoader)") == some(Replace("cfg = yaml.safe_load(open(p))"))
  assert action("py-yaml-load", "cfg = yaml.load(f, yaml.Loader)") is none
  assert action("py-bare-except", "    except:") == some(Replace("    except Exception:"))
  assert action("js-loose-eq", "if (typeof x == 'string') " + r"{") == some(Replace("if (typeof x === 'string') " + r"{"))
  assert action("js-loose-eq", "if (a == b) " + r"{") is none
  assert action("py-tls-off", "requests.get(u, verify=False)") == some(Replace("requests.get(u, verify=True)"))
  assert action("unused-suppression", "x = 1  # sift:ignore py-eval -- old") == some(Replace("x = 1"))
  assert action("unused-suppression", "    // sift:ignore-next-line js-eval") is some(Delete)
  assert action("py-eval", "eval(x)") is none
}

test "diff" {
  let lines = ["a", "debugger;", "b", "c", "d", "e", "f", "g", "cfg = yaml.load(f)", "h"]
  let (acts, _) = plan(lines, [f("js-debugger", 2), f("py-yaml-load", 9)])
  assert diff("x.js", lines, acts, 1) == [
    "--- a/x.js",
    "+++ b/x.js",
    "@@ -1,3 +1,2 @@",
    " a",
    "-debugger;",
    " b",
    "@@ -8,3 +7,3 @@",
    " g",
    "-cfg = yaml.load(f)",
    "+cfg = yaml.safe_load(f)",
    " h",
  ]
}

test "apply" {
  let (out, done) = apply(
    ["import yaml", "debugger;", "cfg = yaml.load(f)", "x = 1"],
    [f("js-debugger", 2), f("py-yaml-load", 3), f("py-eval", 4)],
  )
  assert out == ["import yaml", "cfg = yaml.safe_load(f)", "x = 1"]
  assert done.map(x => x.rule) == ["js-debugger", "py-yaml-load"]
}
