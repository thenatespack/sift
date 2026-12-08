/// Path patterns, as in .gitignore, for `ignore` in .sift.toml and extension file names:
///   *       any characters within one folder or file name
///   ?       one character
///   **      any number of folders
///   name    without a `/`: a file or folder with that name anywhere ("*.pb.go", "generated")
///   dir/    ending in `/`: a folder with that name anywhere, and everything in it
///   a/b/*   with a `/` at the start or inside: from the project's root ("src/gen/**", "/docs/")

/// Wildcard match of one name against one pattern segment (`*` and `?`).
fn name_match(p: [char], s: [char]): bool {
  var pi = 0
  var si = 0
  var star = -1
  var mark = 0
  while si < s.len() {
    if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
      pi += 1
      si += 1
    } else if pi < p.len() && p[pi] == '*' {
      star = pi
      mark = si
      pi += 1
    } else if star >= 0 {
      pi = star + 1
      mark += 1
      si = mark
    } else {
      return false
    }
  }
  while pi < p.len() && p[pi] == '*' { pi += 1 }
  pi == p.len()
}

/// Segments of a pattern against segments of a path, with `**` spanning any number.
fn segs_match(ps: [str], pi: int, ss: [str], si: int): bool {
  if pi == ps.len() { return si == ss.len() }
  if ps[pi] == "**" {
    for k in si..ss.len() + 1 {
      if segs_match(ps, pi + 1, ss, k) { return true }
    }
    return false
  }
  if si == ss.len() { return false }
  name_match(ps[pi].chars(), ss[si].chars()) && segs_match(ps, pi + 1, ss, si + 1)
}

fn segments(p: str): [str] =
  (p.strip_prefix("./") else p).split("/").filter(x => x != "" && x != ".")

/// Whether `path` (relative to the project root) is matched by `pattern`.
pub fn matches(pattern: str, path: str): bool {
  let segs = segments(path)
  var p = pattern.trim()
  if p == "" || p.starts_with("#") { return false }
  let dir = p.ends_with("/")
  if dir { p = p[0..p.len() - 1] }
  let anchored = p.contains("/")
  let ps = segments(p)
  if ps.len() == 0 || segs.len() == 0 { return false }
  if !anchored {
    // A name anywhere: any folder on the way, or (unless it's folder-only) the file itself.
    let n = if dir { segs.len() - 1 } else { segs.len() }
    return (0..n).any(i => name_match(ps[0].chars(), segs[i].chars()))
  }
  // From the root: the whole path, or a folder that contains it.
  if !dir && segs_match(ps, 0, segs, 0) { return true }
  (1..segs.len()).any(k => segs_match(ps, 0, segs.take(k), 0))
}

/// Whether the end of `path` matches `pattern`: ".github/workflows/*.yml" matches
/// "x/.github/workflows/ci.yml". For extension file names.
pub fn tail_matches(pattern: str, path: str): bool =
  segs_match(["**"] + segments(pattern), 0, segments(path), 0)

pub fn any(patterns: [str], path: str): bool = patterns.any(p => matches(p, path))

test "names anywhere" {
  assert matches("*.pb.go", "api/v1/user.pb.go")
  assert !matches("*.pb.go", "api/v1/user.go")
  assert matches("generated", "src/generated/x.py")
  assert matches("generated", "generated")
  assert matches("fixtures/", "tests/fixtures/a.json")
  assert !matches("fixtures/", "tests/fixtures")  // a file named like the folder
}

test "rooted patterns" {
  assert matches("src/gen/**", "src/gen/a/b.ts")
  assert matches("src/gen", "src/gen/a.ts")
  assert matches("docs/", "docs/x.md")
  assert matches("docs/", "src/docs/x.md")  // like .gitignore: a folder name anywhere
  assert !matches("/docs/", "src/docs/x.md")
  assert matches("/docs/", "docs/x.md")
  assert matches("src/*.js", "./src/app.js")
  assert !matches("src/*.js", "src/lib/app.js")
  assert matches("**/legacy/*.c", "a/b/legacy/x.c")
}

test "tails" {
  assert tail_matches(".github/workflows/*.yml", "./repo/.github/workflows/ci.yml")
  assert tail_matches(".github/workflows/*.yml", ".github/workflows/ci.yml")
  assert !tail_matches(".github/workflows/*.yml", "repo/config/ci.yml")
}
