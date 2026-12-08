/// Score history: with `--record` (or `history = true` in .sift.toml) each run appends its
/// scores to `<project>/.sift/history.jsonl`, one JSON object per line. Reports show the trend
/// whenever the file exists. Commit it to share the trend with the team.

pub struct Entry {
  date: str,    // YYYY-MM-DD
  time: int,    // Unix milliseconds
  commit: str,  // short HEAD commit, "" outside git
  overall: int,
  grade: str,
  security: int,
  quality: int,
  smells: int,
  debt: int,
  findings: int,
  critical: int,
  high: int,
  debt_minutes: int,
  loc: int,
}

pub fn path(root_abs: str): str = "{root_abs}/.sift/history.jsonl"

pub fn entry(s: score.Summary, now_ms: int, commit: str): Entry {
  let cat = (k: str) => s.cats.find(c => c.key == k)?.score else 0
  Entry {
    date: blame.date(now_ms / 1000),
    time: now_ms,
    commit,
    overall: s.overall,
    grade: s.grade,
    security: cat("security"),
    quality: cat("quality"),
    smells: cat("smell"),
    debt: cat("debt"),
    findings: s.by_sev.values().sum(),
    critical: s.by_sev.get("critical") else 0,
    high: s.by_sev.get("high") else 0,
    debt_minutes: s.debt_minutes,
    loc: s.loc,
  }
}

/// The recorded entries, oldest first; lines that don't parse are skipped.
pub fn parse(text: str): [Entry] {
  var out: [Entry] = []
  for l in text.split("\n") {
    if l.trim() == "" { continue }
    let r: Entry! = json.decode(l)
    match r {
      ok(e) => out.push(e)
      err(_) => {}
    }
  }
  out
}

pub fn read(root_abs: str): [Entry] uses fs = parse(fs.read(path(root_abs)) else "")

/// Appends `e`, replacing the last entry when it is for the same commit on the same day (so
/// re-running while working doesn't flood the history). Returns the new history.
pub fn record(root_abs: str, e: Entry): [Entry]! uses fs {
  var xs = read(root_abs)
  if xs.len() > 0 {
    let last = xs[xs.len() - 1]
    if last.commit == e.commit && last.date == e.date { xs.pop() }
  }
  xs.push(e)
  if !fs.is_dir("{root_abs}/.sift") { fs.mkdir("{root_abs}/.sift")? }
  fs.write(path(root_abs), xs.map(x => json.encode(x)).join("\n") + "\n")?
  xs
}

/// "▁▂▄▆█" for a series of 0-100 scores.
pub fn spark(xs: [int]): str {
  let bars = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"]
  if xs.len() == 0 { return "" }
  let lo = xs.min() else 0
  let hi = xs.max() else 100
  let span = max(1, hi - lo)
  xs.map(x => bars[min(7, (x - lo) * 8 / span)]).join("")
}

test "history parsing and sparklines" {
  let e = Entry {
    date: "2026-12-01",
    time: 1,
    commit: "abc",
    overall: 61,
    grade: "D",
    security: 60,
    quality: 70,
    smells: 80,
    debt: 90,
    findings: 9,
    critical: 0,
    high: 2,
    debt_minutes: 60,
    loc: 1000,
  }
  let text = json.encode(e) + "\nnot json\n" + json.encode(Entry { overall: 74, ..e }) + "\n"
  let xs = parse(text)
  assert xs.len() == 2
  assert xs[1].overall == 74
  assert spark([0, 50, 100]) == "▁▅█"
  assert spark([70, 70]) == "▁▁"
}
