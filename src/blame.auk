/// Who last changed each flagged line, from `git blame`: commit, author, date and message.
///
/// Only lines that are reported get blamed (`git blame -L n,n` per line), only in files git
/// tracks, so this stays fast in big repositories. Outside a git repository, or without git,
/// there is simply no blame.

pub struct Blame {
  commit: str,  // short hash, or "" when the line isn't committed yet
  sha: str,     // the full hash

  author: str,
  email: str,
  date: str,     // YYYY-MM-DD, the author date
  summary: str,  // the commit message's first line
}

/// The top of the git work tree holding `abs` (a folder or file), found by looking for `.git`.
pub fn repo_root(abs: str): str? uses fs {
  var dir = if fs.is_dir(abs) { abs } else { parent(abs) }
  loop {
    if fs.exists("{dir}/.git") { return some(dir) }
    if dir == "/" || dir == "" { return none }
    dir = parent(dir)
  }
}

fn parent(p: str): str {
  let parts = p.split("/")
  if parts.len() <= 2 { "/" } else { parts.take(parts.len() - 1).join("/") }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (Howard Hinnant's method).
fn civil(days: int): (int, int, int) {
  let z = days + 719468
  let era = if z >= 0 { z } else { z - 146096 } / 146097
  let doe = z - era * 146097
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
  let y = yoe + era * 400
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
  let mp = (5 * doy + 2) / 153
  let d = doy - (153 * mp + 2) / 5 + 1
  let m = if mp < 10 { mp + 3 } else { mp - 9 }
  (if m <= 2 { y + 1 } else { y }, m, d)
}

/// "YYYY-MM-DD" for a Unix time in seconds.
/// UTC time in ISO 8601: `2026-12-08T18:50:12Z`.
pub fn iso(secs: int): str {
  let t = ((secs % 86400) + 86400) % 86400
  "{date(secs)}T{t / 3600:02}:{t % 3600 / 60:02}:{t % 60:02}Z"
}

pub fn date(secs: int): str {
  let (y, m, d) = civil(secs / 86400)
  "{y:04}-{m:02}-{d:02}"
}

/// Parses `git blame --porcelain` output into final line number -> Blame.
/// Each group starts `<40-hex sha> <orig line> <final line> [<count>]`; the commit's details
/// (author, author-mail, author-time, summary) appear only the first time a commit is seen.
pub fn parse(out: str): {int: Blame} {
  var commits: {str: Blame} = {}
  var lines: {int: str} = {}  // final line -> commit sha
  var sha = ""
  var cur = Blame { commit: "", sha: "", author: "", email: "", date: "", summary: "" }
  var final_line = 0
  for l in out.split("\n") {
    if l.starts_with("\t") {
      // The line's content ends the group: remember what we learned about its commit.
      if !commits.contains(sha) { commits[sha] = cur }
      lines[final_line] = sha
      continue
    }
    let ws = l.split(" ")
    let head = ws.first() else ""
    if head.len() == 40 && head.chars().all(c => c.is_digit(16)) && ws.len() >= 3 {
      sha = head
      final_line = int.parse(ws[2]) else 0
      cur = commits.get(sha) else Blame {
        commit: if sha.chars().all(c => c == '0') { "" } else { sha[0..8] },
        sha: if sha.chars().all(c => c == '0') { "" } else { sha },
        author: "",
        email: "",
        date: "",
        summary: "",
      }
    } else if l.starts_with("author ") {
      cur = Blame { author: l[7..l.len()], ..cur }
    } else if l.starts_with("author-mail ") {
      cur = Blame { email: l[12..l.len()].trim().replace("<", "").replace(">", ""), ..cur }
    } else if l.starts_with("author-time ") {
      cur = Blame { date: date(int.parse(l[12..l.len()]) else 0), ..cur }
    } else if l.starts_with("summary ") {
      cur = Blame { summary: l[8..l.len()], ..cur }
    }
  }
  var out_map: {int: Blame} = {}
  for n, s in lines {
    match commits.get(s) {
      some(b) => out_map[n] = if b.commit == "" {
        Blame { author: "", email: "", date: "", summary: "not committed yet", ..b }
      } else {
        b
      }
      none => {}
    }
  }
  out_map
}

/// Blames the given lines of files. `files` maps each file's absolute path to its display
/// path; `wanted` lists (display path, line) pairs. Returns "display:line" -> Blame.
pub fn collect(
  top: str,
  files: {str: str},
  wanted: [(str, int)],
  max_files: int,
): ({str: Blame}, int) uses proc {
  var result: {str: Blame} = {}
  // Files git knows about; blaming anything else would only make git complain.
  let tracked_out = proc.run("git", [
    "-C",
    top,
    "ls-files",
    "--full-name",
  ]) else { return (result, 0) }
  var tracked: {str: bool} = {}
  for t in tracked_out.split("\n") {
    if t != "" { tracked[t] = true }
  }
  var by_file: {str: [int]} = {}
  for (f, n) in wanted {
    if n > 0 {
      var xs = by_file.get(f) else []
      if !xs.contains(n) { xs.push(n) }
      by_file[f] = xs
    }
  }
  var skipped = 0
  var done = 0
  for abs, display in files {
    let ns = by_file.get(display) else { continue }
    let rel = abs.strip_prefix(top + "/") else { continue }
    if !tracked.contains(rel) { continue }
    if done >= max_files {
      skipped += 1
      continue
    }
    done += 1
    var args = ["-C", top, "blame", "--porcelain"]
    for n in ns.sort() { args = args + ["-L", "{n},{n}"] }
    args = args + ["--", rel]
    let out = proc.run("git", args) else { continue }
    for n, b in parse(out) { result["{display}:{n}"] = b }
  }
  (result, skipped)
}

/// The repository's web address, from its `origin` remote, for linking commits:
/// git@github.com:o/r.git and https://github.com/o/r.git both give https://github.com/o/r.
/// "" when there's no remote or it isn't on a web host Sift knows.
pub fn web_url(top: str): str uses proc {
  let raw = (proc.run("git", ["-C", top, "config", "--get", "remote.origin.url"]) else "").trim()
  web_url_of(raw)
}

pub fn web_url_of(raw: str): str {
  var u = raw.strip_suffix(".git") else raw
  if u.starts_with("git@") {
    // git@host:owner/repo
    let rest = u[4..u.len()]
    let k = rest.find(":") else { return "" }
    u = "https://" + rest[0..k] + "/" + rest[k + 1..rest.len()]
  } else if u.starts_with("ssh://git@") {
    u = "https://" + u[10..u.len()]
  } else if u.starts_with("http://") {
    u = "https://" + u[7..u.len()]
  }
  // Drop credentials (https://user:token@host/...).
  match u.find("@") {
    some(at) => if u.starts_with("https://") && at < (u[8..u.len()].find("/") else u.len()) + 8 {
      u = "https://" + u[at + 1..u.len()]
    }
    none => {}
  }
  let hosts = ["github.com", "gitlab.com", "bitbucket.org", "codeberg.org"]
  if u.starts_with("https://") && hosts.any(h => u[8..u.len()].starts_with(h + "/")) {
    u
  } else {
    ""
  }
}

/// Whether a blame entry belongs to a contributor matching `who` (name or email, any case).
pub fn by(b: Blame, who: str): bool {
  let w = who.lower()
  b.commit != "" && (b.author.lower().contains(w) || b.email.lower().contains(w))
}

/// "a1b2c3d4 · Ada Lovelace · 2024-03-01 · Fix login timeout"
pub fn line(b: Blame): str = if b.commit == "" {
  "not committed yet"
} else {
  "{b.commit} · {b.author} · {b.date} · {b.summary}"
}

test "web urls" {
  assert web_url_of("git@github.com:ada/engine.git") == "https://github.com/ada/engine"
  assert web_url_of("https://github.com/ada/engine.git") == "https://github.com/ada/engine"
  assert web_url_of("https://ada:tok3n@gitlab.com/ada/engine") == "https://gitlab.com/ada/engine"
  assert web_url_of("ssh://git@codeberg.org/ada/engine.git") == "https://codeberg.org/ada/engine"
  assert web_url_of("/srv/git/engine.git") == ""
  assert web_url_of("") == ""
}

test "dates" {
  assert date(0) == "1970-01-01"
  assert date(951782400) == "2000-02-29"
  assert date(1709251200) == "2024-03-01"
}

test "porcelain parsing" {
  let sha = "4f2a9c1d0b3e5f6a7b8c9d0e1f2a3b4c5d6e7f80"
  let out = [
    "{sha} 10 12 1",
    "author Ada Lovelace",
    "author-mail <ada@example.com>",
    "author-time 1709251200",
    "author-tz +0000",
    "summary Fix login timeout",
    "filename app.py",
    "\tx = 1",
    "{sha} 11 30 1",
    "filename app.py",
    "\ty = 2",
    "0000000000000000000000000000000000000000 40 40 1",
    "author Not Committed Yet",
    "author-mail <not.committed.yet>",
    "author-time 1765000000",
    "summary Version of app.py from app.py",
    "filename app.py",
    "\tz = 3",
  ].join("\n")
  let m = parse(out)
  let a = m.get(12) else { return fail("no line 12") }
  assert a.commit == "4f2a9c1d"
  assert a.author == "Ada Lovelace"
  assert a.email == "ada@example.com"
  assert a.date == "2024-03-01"
  assert a.summary == "Fix login timeout"
  assert (m.get(30) else a).summary == "Fix login timeout"  // repeated commit: details reused
  let u = m.get(40) else { return fail("no line 40") }
  assert u.commit == ""
  assert line(u) == "not committed yet"
}
