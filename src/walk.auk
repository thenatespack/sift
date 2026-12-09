/// Finds the files to analyze and loads them.

pub let SKIP_DIRS = [
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  ".raft",
  "__pycache__",
  "venv",
  ".venv",
  "env",
  "dist",
  "build",
  "target",
  "out",
  ".next",
  ".nuxt",
  "coverage",
  ".tox",
  ".mypy_cache",
  "_vendor",
  "third_party",
  "bower_components",
  "jspm_packages",
  ".pytest_cache",
  ".idea",
  ".vscode",
  "vendor",
  "site-packages",
  ".cache",
]

let SKIP_FILES = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "raft.lock", "poetry.lock"]

let MAX_BYTES = 2_000_000

/// The language of a path, or none for files Sift doesn't read.
/// The extension language claiming a file name, if any: by suffix (".go") or whole name.
/// Entries are suffixes (".go"), exact names ("Dockerfile"), name patterns ("Dockerfile.*")
/// or path patterns matched against the end of the path (".github/workflows/*.yml").
fn claims(e: str, path: str, base: str, lower: str): bool {
  let el = e.lower()
  if e.contains("/") {
    glob.tail_matches(e, path)
  } else if e.contains("*") || e.contains("?") {
    // A capitalized pattern (`Dockerfile.*`) names a file by convention, so its case counts:
    // it must not claim `dockerfile.toml`. An all-lowercase one (`*.dockerfile`) ignores case.
    if e == el { glob.matches(el, lower) } else { glob.matches(e, base) }
  } else {
    lower == el || (e.starts_with(".") && lower.ends_with(el))
  }
}

fn custom_lang(path: str, base: str, specs: [model.LangSpec]): model.Lang? {
  let lower = base.lower()
  // Path patterns are the most specific, so they win over plain suffixes.
  let pick = specs.find(
    sp => sp.extensions.any(e => e.contains("/") && claims(e, path, base, lower)),
  )
  let any = specs.find(sp => sp.extensions.any(e => claims(e, path, base, lower)))
  match if pick is some(_) { pick } else { any } {
    some(sp) => some(model.Custom(sp))
    none => none
  }
}

pub fn lang_of(path: str, specs: [model.LangSpec]): model.Lang? {
  let base = path.split("/").last() else path
  let lower = base.lower()
  let ext = custom_lang(path, base, specs)
  if SKIP_FILES.contains(base) || lower.ends_with(".min.js") || lower.ends_with(".map") {
    none
  } else if lower.ends_with(".py") || lower.ends_with(".pyw") {
    some(model.Python)
  } else if [".ts", ".tsx", ".mts", ".cts"].any(e => lower.ends_with(e)) &&
    !lower.ends_with(".d.ts") {
    some(model.TypeScript)
  } else if [".js", ".jsx", ".mjs", ".cjs"].any(e => lower.ends_with(e)) {
    some(model.JavaScript)
  } else if lower.ends_with(".auk") {
    some(model.Auk)
  } else if lower.ends_with(".rs") {
    some(model.Rust)
  } else if ext is some(_) {
    ext
  } else if lower == ".env" ||
    lower.starts_with(".env.") ||
    lower == "dockerfile" ||
    [
      ".json",
      ".yml",
      ".yaml",
      ".toml",
      ".ini",
      ".cfg",
      ".conf",
      ".properties",
      ".sh",
      ".bash",
      ".zsh",
      ".tf",
      ".xml",
      ".pem",
      ".key",
    ].any(e => lower.ends_with(e)) {
    some(model.Config)
  } else {
    none
  }
}

fn join(dir: str, name: str): str = if dir.ends_with("/") { dir + name } else { "{dir}/{name}" }

fn walk(path: str, specs: [model.LangSpec], out: var [str]) uses fs {
  if fs.is_dir(path) {
    let names = fs.list(path) else []
    for n in names {
      let full = join(path, n)
      if fs.is_dir(full) {
        if !SKIP_DIRS.contains(n) && (!(n.starts_with(".") && n.len() > 1) || n == ".github") {
          walk(full, specs, &out)
        }
      } else if lang_of(full, specs) is some(_) {
        out.push(full)
      }
    }
  } else if fs.exists(path) {
    out.push(path)
  }
}

/// Whether a path (relative or not) runs through a folder Sift never reads.
pub fn skipped(path: str): bool = path.split("/").any(seg => SKIP_DIRS.contains(seg)) ||
  SKIP_FILES.contains(path.split("/").last() else "")

/// Every analyzable file under `root` (or `root` itself if it is a file), sorted.
pub fn collect(root: str, specs: [model.LangSpec]): [str] uses fs {
  var out: [str] = []
  walk(root, specs, &out)
  out
}

/// Reads and scrubs one file; none if it can't be read as text or is too large.
pub fn load(path: str, display: str, specs: [model.LangSpec]): model.Source? uses fs {
  let text = fs.read(path) else { return none }
  if text.byte_len() > MAX_BYTES { return none }
  some(from_text(path, display, text, specs))
}

/// A source from text in memory; `path` decides the language (Config when unknown).
pub fn from_text(path: str, display: str, text: str, specs: [model.LangSpec]): model.Source {
  let lang = lang_of(path, specs) else model.Config
  let lines = text.replace("\r\n", "\n").split("\n")
  let s = scrub.scrub(lines, lang)
  model.Source {
    path: display,
    lang,
    lines,
    code: s.0,
    comments: s.1,
    tests: test_lines(path, lang, s.0),
  }
}

/// Whether a path names a test file by the usual conventions.
test "capitalized name patterns are case-sensitive" {
  let langs = ext.builtin().langs
  assert lang_of("Dockerfile.dev", langs)?.name() == some("Dockerfile")
  assert lang_of("app.dockerfile", langs)?.name() == some("Dockerfile")
  assert !(lang_of("extensions/dockerfile.toml", langs)?.name() == some("Dockerfile"))
}

/// A generated file, by the marker generators put at the top: Go's "Code generated ... DO NOT
/// EDIT.", "@generated", "auto-generated". Nobody edits it by hand, so only its security
/// findings are worth reporting.
pub fn generated(s: model.Source): bool =
  s.lines.take(12).any(l => {
    let x = l.lower()
    (x.contains("code generated") && x.contains("do not edit")) || x.contains("@generated") ||
      x.contains("auto-generated") || x.contains("autogenerated") ||
      (x.contains("generated by") && (x.contains("do not edit") || x.contains("don't edit")))
  })

pub fn is_test_path(path: str): bool {
  let p = "/" + path.lower()
  let base = p.split("/").last() else p
  p.contains("/tests/") ||
    p.contains("/test/") ||
    p.contains("/__tests__/") ||
    p.contains("/spec/") ||
    base.starts_with("test_") ||
    base.ends_with("_test.py") ||
    base.contains(".test.") ||
    base.contains(".spec.") ||
    base == "conftest.py" ||
    base.ends_with("_test.rs") ||
    base == "tests.rs" ||
    p.contains("/benches/") ||
    // Fixtures and test data: test vectors, sample keys and recorded responses.
    p.contains("/testdata/") ||
    p.contains("/test-data/") ||
    p.contains("/fixtures/") ||
    p.contains("/__fixtures__/") ||
    p.contains("/__mocks__/")
}

/// Marks test code line by line: all of a test file, each Auk `test "..." { }` block, or each
/// Rust item under `#[cfg(test)]` / `#[test]`.
fn test_lines(path: str, lang: model.Lang, code: [str]): [bool] {
  if is_test_path(path) { return code.map(_ => true) }
  match lang {
    Custom(sp) => {
      let p = path.lower()
      if sp.test_files.any(f => p.contains(f.lower())) { return code.map(_ => true) }
    }
    _ => {}
  }
  var out = code.map(_ => false)
  if !(lang is model.Auk) && !(lang is model.Rust) { return out }
  var depth = 0
  var inside = false
  for i in 0..code.len() {
    let t = code[i].trim()
    if !inside && lang is model.Auk && t.starts_with("test ") { inside = true }
    if !inside &&
      lang is model.Rust &&
      (t.starts_with("#[cfg(test)]") || t.starts_with("#[test]")) {
      inside = true
    }
    if inside {
      out[i] = true
      for c in code[i].chars() {
        if c == '{' { depth += 1 } else if c == '}' { depth -= 1 }
      }
      if depth <= 0 && code[i].contains(r"}") {
        inside = false
        depth = 0
      }
    }
  }
  out
}

test "generated files" {
  let langs = ext.builtin().langs
  assert generated(from_text("a.go", "a.go", "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage a\n", langs))
  assert generated(from_text("a.js", "a.js", "/* @generated */\nexport const a = 1\n", langs))
  assert !generated(from_text("a.py", "a.py", "# the generated report goes to out/\nx = 1\n", langs))
}
