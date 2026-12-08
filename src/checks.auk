/// Structural checks: function metrics, file size, debt markers, commented-out code and
/// duplicated blocks across files.

pub struct Limits {
  func_lines: int,  // a function longer than this is flagged (twice this: high)
  params: int,
  complexity: int,  // cyclomatic complexity (twice this: high)
  depth: int,       // nesting depth
  file_lines: int,
  line_len: int,
  dup_window: int,  // matching significant lines that count as a duplicate block
}

pub let DEFAULT_LIMITS = Limits {
  func_lines: 50,
  params: 5,
  complexity: 10,
  depth: 4,
  file_lines: 500,
  line_len: 120,
  dup_window: 6,
}

fn finding(
  src: model.Source,
  line: int,
  rule: str,
  cat: model.Category,
  sev: model.Sev,
  effort: int,
  msg: str,
): model.Finding {
  let snippet = if line > 0 && line <= src.lines.len() { src.lines[line - 1].trim() } else { "" }
  model.Finding { rule, category: cat, sev, file: src.path, line, message: msg, snippet, effort }
}

/// Function-level quality: length, parameters, complexity, nesting.
pub fn functions(src: model.Source, lim: Limits): [model.Finding] {
  var out: [model.Finding] = []
  for f in funcs.find(src) {
    let line = f.start + 1
    let len = f.end - f.start + 1
    if len > lim.func_lines {
      let sev = if len > lim.func_lines * 2 { model.High } else { model.Medium }
      out.push(
        finding(
          src,
          line,
          "long-function",
          model.Quality,
          sev,
          20 + len / 5,
          "Function `{f.name}` is {len} lines (limit {lim.func_lines}); split it up",
        ),
      )
    }
    if f.complexity > lim.complexity {
      let sev = if f.complexity > lim.complexity * 2 { model.High } else { model.Medium }
      out.push(
        finding(
          src,
          line,
          "complexity",
          model.Quality,
          sev,
          10 + (f.complexity - lim.complexity) * 5,
          "Function `{f.name}` has cyclomatic complexity {f.complexity} (limit {lim.complexity})",
        ),
      )
    }
    if f.params > lim.params {
      let sev = if f.params > lim.params + 3 { model.Medium } else { model.Low }
      out.push(
        finding(
          src,
          line,
          "too-many-params",
          model.Quality,
          sev,
          15,
          "Function `{f.name}` takes {f.params} parameters (limit {lim.params}); group them in a struct/object",
        ),
      )
    }
    if f.depth > lim.depth {
      out.push(
        finding(
          src,
          line,
          "deep-nesting",
          model.Smell,
          model.Medium,
          15,
          "Function `{f.name}` nests {f.depth} levels deep (limit {lim.depth}); use early returns",
        ),
      )
    }
  }
  out
}

let MARKERS = [("FIXME", 2), ("BUG", 2), ("HACK", 2), ("XXX", 2), ("TODO", 1)]

fn has_marker(text: str, m: str): bool {
  let i = text.find(m) else { return false }
  let before = if i > 0 { text[i - 1] } else { ' ' }
  let after = if i + m.len() < text.len() { text[i + m.len()] } else { ' ' }
  !before.is_alpha() && !after.is_alpha()
}

fn looks_like_code(c: str, lang: model.Lang): bool {
  let t = c.trim()
  if t.len() < 4 || t.contains("TODO") || t.starts_with("http") { return false }
  let ends = [";", r"{", r"}", ");", ")"].any(e => t.ends_with(e))
  let starts = match lang {
    Python => ["def ", "import ", "from ", "return ", "print(", "if ", "for ", "self.", "class "]
    Auk => ["fn ", "let ", "var ", "return ", "print(", "if ", "for ", "match "]
    Rust => [
      "fn ",
      "let ",
      "use ",
      "pub ",
      "impl ",
      "struct ",
      "return ",
      "println!",
      "if ",
      "for ",
      "match ",
    ]
    _ => ["function ", "const ", "let ", "var ", "return ", "console.", "if (", "for (", "import "]
  }
  // `name = value` / `obj.field += 1`: a single identifier-ish target before the `=`.
  let assign = match t.find(" = ") {
    some(k) => funcs.words(t[0..k]).len() == 1 || (t[0..k].contains(".") && !t[0..k].contains(" "))
    none => false
  }
  (ends && (t.contains("(") || t.contains("="))) || starts.any(s => t.starts_with(s)) || assign
}

/// File-level checks: size, long lines, indentation, debt markers, commented-out code.
pub fn file(src: model.Source, lim: Limits): [model.Finding] {
  var out: [model.Finding] = []
  let is_code = !(src.lang is model.Config)
  let n = src.lines.len()
  if is_code && n > lim.file_lines {
    let sev = if n > lim.file_lines * 2 { model.High } else { model.Medium }
    out.push(
      finding(
        src,
        0,
        "long-file",
        model.Quality,
        sev,
        60,
        "File has {n} lines (limit {lim.file_lines}); split it into modules",
      ),
    )
  }
  var long_lines = 0
  var first_long = 0
  var tabs = false
  var spaces = false
  var run = 0
  var run_start = 0
  for i in 0..n {
    let line = src.lines[i]
    if is_code && line.len() > lim.line_len {
      long_lines += 1
      if first_long == 0 { first_long = i + 1 }
    }
    if line.starts_with("\t") { tabs = true } else if line.starts_with("  ") { spaces = true }
    // Debt markers live in comments (or anywhere, in config files).
    let note = if is_code { src.comments[i] } else { line }
    if note != "" {
      for (m, level) in MARKERS {
        if has_marker(note, m) {
          let sev = if level == 2 { model.Low } else { model.Info }
          let text = note.trim()
          let msg = if text.starts_with(m) { text } else { "{m}: {text}" }
          out.push(
            finding(
              src,
              i + 1,
              "debt-{m.lower()}",
              model.Debt,
              sev,
              if level == 2 { 30 } else { 15 },
              msg,
            ),
          )
          break
        }
      }
    }
    // Runs of commented-out code.
    // Doc comments (`///`, `//!`, `/**`) hold examples on purpose; they aren't dead code.
    let doc = src.comments[i].starts_with("/") ||
      src.comments[i].starts_with("!") ||
      src.lines[i].trim().starts_with("*")
    let only_comment = is_code && src.code[i].trim() == "" && src.comments[i] != "" && !doc
    if only_comment && looks_like_code(src.comments[i], src.lang) {
      if run == 0 { run_start = i + 1 }
      run += 1
    } else {
      if run >= 3 {
        out.push(
          finding(
            src,
            run_start,
            "commented-code",
            model.Debt,
            model.Low,
            5,
            "{run} lines of commented-out code; delete it (version control remembers)",
          ),
        )
      }
      run = 0
    }
  }
  if run >= 3 {
    out.push(
      finding(
        src,
        run_start,
        "commented-code",
        model.Debt,
        model.Low,
        5,
        "{run} lines of commented-out code; delete it (version control remembers)",
      ),
    )
  }
  if long_lines > 0 {
    out.push(
      finding(
        src,
        first_long,
        "long-lines",
        model.Smell,
        if long_lines > 20 { model.Low } else { model.Info },
        min(long_lines, 30),
        "{long_lines} line(s) longer than {lim.line_len} characters",
      ),
    )
  }
  if is_code && tabs && spaces {
    out.push(
      finding(src, 0, "mixed-indent", model.Smell, model.Low, 5, "Mixes tab and space indentation"),
    )
  }
  out
}

fn significant(s: str): bool {
  let t = s.trim()
  // Argument lists and data tables (lines ending in `,` or an open bracket) repeat naturally.
  t.len() >= 6 &&
    !t.ends_with(",") &&
    !t.ends_with("(") &&
    !t.ends_with("[") &&
    ![r"}", r"{", ")", "]", r"});", r"},", "end", "else:", r"} else {", "pass", "return"].contains(
      t,
    ) &&
    !t.starts_with("import ") &&
    !t.starts_with("from ") &&
    !t.starts_with("#include")
}

struct Loc { file: int, line: int }

/// Duplicated blocks: `window` consecutive significant code lines that appear in more than one
/// place. Each copy is reported once, pointing at another copy.
pub fn duplicates(srcs: [model.Source], window: int): [model.Finding] {
  // Per file: the significant lines with their line numbers.
  var sig: [[(int, str)]] = []
  for s in srcs {
    let test_file = s.tests.len() > 0 && s.tests.all(t => t)
    if s.lang is model.Config || test_file {
      sig.push([])
    } else {
      var xs: [(int, str)] = []
      for i in 0..s.code.len() {
        let t = s.code[i].trim()
        if significant(t) { xs.push((i + 1, t)) }
      }
      sig.push(xs)
    }
  }
  var seen: {str: [Loc]} = {}
  for fi in 0..sig.len() {
    let xs = sig[fi]
    if xs.len() >= window {
      for k in 0..=xs.len() - window {
        let key = xs[k..k + window].map(p => p.1).join("\n")
        var locs = seen.get(key) else []
        locs.push(Loc { file: fi, line: xs[k].0 })
        seen[key] = locs
      }
    }
  }
  var out: [model.Finding] = []
  for fi in 0..sig.len() {
    let xs = sig[fi]
    if xs.len() < window { continue }
    var k = 0
    while k <= xs.len() - window {
      let key = xs[k..k + window].map(p => p.1).join("\n")
      let locs = seen.get(key) else []
      if locs.len() > 1 {
        // Extend the block while the following windows are duplicated too.
        var end = k
        while end + 1 <= xs.len() - window &&
          (seen.get(xs[end + 1..end + 1 + window].map(p => p.1).join("\n")) else []).len() > 1 {
          end += 1
        }
        let first = xs[k].0
        let last = xs[end + window - 1].0
        // A copy elsewhere: another file, or a part of this file the block doesn't overlap.
        let others = locs.filter(
          l => l.file != fi || l.line > last || l.line < first - (last - first),
        )
        let other = others.first() else {
          k += 1
          continue
        }
        let span = last - first + 1
        let src = srcs[fi]
        let at_text = if other.file == fi {
          "line {other.line}"
        } else {
          "{srcs[other.file].path}:{other.line}"
        }
        out.push(model.Finding {
          rule: "duplicate-code",
          category: model.Quality,
          sev: if span >= 30 { model.Medium } else { model.Low },
          file: src.path,
          line: first,
          message: "Lines {first}-{last} are duplicated at {at_text}; extract shared code",
          snippet: src.lines[first - 1].trim(),
          effort: 10 + span / 2,
        })
        k = end + window
      } else {
        k += 1
      }
    }
  }
  out
}

/// Drops findings on lines marked `sift:ignore` (or the line after a `sift:ignore-next-line`).
pub fn suppress(findings: [model.Finding], srcs: [model.Source]): [model.Finding] {
  var ignored: {str: bool} = {}
  for s in srcs {
    for i in 0..s.lines.len() {
      let l = s.lines[i]
      if l.contains("sift:ignore-next-line") {
        ignored["{s.path}:{i + 2}"] = true
      } else if l.contains("sift:ignore-file") {
        ignored["{s.path}:*"] = true
      } else if l.contains("sift:ignore") {
        ignored["{s.path}:{i + 1}"] = true
      }
    }
  }
  findings.filter(f => !ignored.contains("{f.file}:{f.line}") && !ignored.contains("{f.file}:*"))
}
