/// What git knows beyond blame: which lines changed since a branch (`--since`), and how often
/// each file changes (change hotspots). Paths here are relative to the repository's top.

/// Lines added or changed since a ref, committed or not.
pub struct Changes {
  base: str,            // the merge-base commit compared against
  lines: {str: [int]},  // path -> changed line numbers (1-based)
  new_files: [str],     // added since the base, or untracked: everything in them is new
}

/// "src/a b.py" from a diff header's `b/src/a b.py` or `"b/src/a\tb.py"`.
fn diff_path(s: str): str {
  let t = if s.starts_with("\"") && s.ends_with("\"") { s[1..s.len() - 1] } else { s }
  t.strip_prefix("b/") else t.strip_prefix("a/") else t
}

/// Parses `git diff --unified=0` into changed lines per file.
pub fn parse_diff(out: str): ({str: [int]}, [str]) {
  var lines: {str: [int]} = {}
  var added: [str] = []
  var file = ""
  var from_null = false
  for l in out.split("\n") {
    if l.starts_with("--- ") {
      from_null = l == "--- /dev/null"
    } else if l.starts_with("+++ ") {
      file = if l == "+++ /dev/null" { "" } else { diff_path(l[4..l.len()]) }
      if file != "" && from_null { added.push(file) }
    } else if l.starts_with("@@ ") && file != "" {
      // @@ -a,b +c,d @@: lines c .. c+d-1 are new (d defaults to 1; 0 is a pure deletion).
      let w = l.split(" ").find(w => w.starts_with("+")) else "+0,0"
      let plus = w[1..w.len()]
      let parts = plus.split(",")
      let start = int.parse(parts[0]) else 0
      let count = if parts.len() > 1 { int.parse(parts[1]) else 0 } else { 1 }
      var xs = lines.get(file) else []
      for n in start..start + count { xs.push(n) }
      lines[file] = xs
    }
  }
  (lines, added)
}

/// Lines changed between the merge base of `rev` and HEAD, plus uncommitted and untracked
/// work: what a pull request from this checkout would add.
pub fn changes_since(top: str, rev: str): Changes! uses proc {
  let base = (proc.run("git", ["-C", top, "merge-base", rev, "HEAD"]) else {
    return fail("--since {rev}: git can't find that branch or commit here")
  }).trim()
  let out = proc.run("git", [
    "-C",
    top,
    "diff",
    "--no-color",
    "--no-ext-diff",
    "--unified=0",
    "--find-renames",
    base,
  ]) else {
    return fail("--since {rev}: git diff failed")
  }
  let (lines, added) = parse_diff(out)
  let untracked = (proc.run("git", [
    "-C",
    top,
    "ls-files",
    "--others",
    "--exclude-standard",
  ]) else "")
    .split("\n")
    .filter(x => x != "")
  Changes { base, lines, new_files: added + untracked }
}

/// Lines in the staged changes (what `git commit` would record), for pre-commit hooks.
pub fn staged(top: str): Changes! uses proc {
  let out = proc.run("git", [
    "-C",
    top,
    "diff",
    "--cached",
    "--no-color",
    "--no-ext-diff",
    "--unified=0",
    "--find-renames",
  ]) else {
    return fail("--staged: git diff --cached failed")
  }
  let (lines, added) = parse_diff(out)
  Changes { base: "HEAD", lines, new_files: added }
}

/// How often files change: commits and distinct authors per path.
pub struct Churn { commits: {str: int}, authors: {str: int} }

pub fn parse_log(out: str): Churn {
  var commits: {str: int} = {}
  var people: {str: [str]} = {}
  var who = ""
  for l in out.split("\n") {
    if l.starts_with("@@") {
      who = l[2..l.len()].lower()
    } else if l.trim() != "" {
      commits[l] = (commits.get(l) else 0) + 1
      var xs = people.get(l) else []
      if !xs.contains(who) { xs.push(who) }
      people[l] = xs
    }
  }
  var authors: {str: int} = {}
  for f, xs in people { authors[f] = xs.len() }
  Churn { commits, authors }
}

/// Commits touching each file under `rel` (a folder relative to `top`, "" for all) in the
/// last `months` months. Merges are left out: they repeat their branches' changes.
pub fn churn(top: str, rel: str, months: int): Churn uses proc {
  let out = proc.run("git", [
    "-C",
    top,
    "log",
    "--no-merges",
    "--since={months} months ago",
    "--format=@@%ae",
    "--name-only",
    "--",
    if rel == "" { "." } else { rel },
  ]) else ""
  parse_log(out)
}

test "diff parsing" {
  let out = [
    "diff --git a/app.py b/app.py",
    "--- a/app.py",
    "+++ b/app.py",
    "@@ -3 +3,2 @@ def f():",
    "-x",
    "+y",
    "+z",
    "@@ -10,2 +11,0 @@",
    "diff --git a/new.py b/new.py",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/new.py",
    "@@ -0,0 +1 @@",
    "+print(1)",
    "--- a/gone.py",
    "+++ /dev/null",
    "@@ -1 +0,0 @@",
  ].join("\n")
  let (lines, added) = parse_diff(out)
  assert lines.get("app.py") == some([3, 4])
  assert lines.get("new.py") == some([1])
  assert !lines.contains("gone.py")
  assert added == ["new.py"]
}

test "log parsing" {
  let c = parse_log("@@ada@x.dev\n\na.py\nb.py\n@@grace@x.dev\n\na.py\n@@Ada@x.dev\n\na.py\n")
  assert c.commits.get("a.py") == some(3)
  assert c.authors.get("a.py") == some(2)
  assert c.commits.get("b.py") == some(1)
}

/// The checked-out commit of the repository at `top`: hash, branch and uncommitted changes
/// to tracked files. `branch` is used when HEAD is detached (CI checkouts).
pub fn head(top: str, time: str, branch: str): model.ScanInfo uses proc {
  let commit = (proc.run("git", ["-C", top, "rev-parse", "HEAD"]) else "").trim()
  if commit == "" { return model.ScanInfo { time, ..model.NO_SCAN } }
  let b = (proc.run("git", ["-C", top, "symbolic-ref", "--quiet", "--short", "HEAD"]) else "").trim()
  let st = proc.run("git", ["-C", top, "status", "--porcelain", "--untracked-files=no"]) else ""
  model.ScanInfo {
    time,
    commit,
    short_commit: commit[0..min(8, commit.len())],
    branch: if b != "" { b } else { branch },
    dirty: st.trim() != "",
  }
}

/// `main @ 63db0ac4 (uncommitted changes)`, or "" outside git.
pub fn describe(s: model.ScanInfo): str {
  if s.commit == "" { return "" }
  let at = if s.branch != "" { "{s.branch} @ {s.short_commit}" } else { s.short_commit }
  if s.dirty { "{at} (uncommitted changes)" } else { at }
}
