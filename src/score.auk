/// Turns findings into scores, grades and a tech-debt estimate.
///
/// Category score: 100 minus penalty points per 1,000 lines of code (at least one KLOC is
/// assumed, so small projects aren't over-punished), halved outside security. Penalties: critical 25, high 10,
/// medium 4, low 1, info 0. Security is also capped by its worst finding: any critical caps
/// it at 40 (F), any high at 65 (D), any medium at 85 (B).
/// Overall: security 35%, quality 25%, smells 20%, debt 20%, never more than 15 points above
/// the security score.
/// Debt ratio (SQALE): fix time / (lines of code x 30 min per line to write). A <= 5%,
/// B <= 10%, C <= 20%, D <= 50%, else E.

pub struct CatScore { name: str, key: str, score: int, grade: str, count: int, penalty: int }

pub struct Hotspot { file: str, penalty: int, count: int }

/// A file that is both complex and often changed: where bugs tend to come from.
pub struct ChurnSpot {
  file: str,
  commits: int,     // commits touching it in the period
  authors: int,     // distinct people in those commits
  complexity: int,  // summed cyclomatic complexity of its functions
  loc: int,
  findings: int,
  score: int,  // commits x complexity
}

pub struct Summary {
  root: str,  // the scanned folder's name
  path: str,  // its absolute path
  files: int,
  loc: int,
  functions: int,
  languages: {str: int},
  by_sev: {str: int},
  cats: [CatScore],
  overall: int,
  grade: str,
  debt_minutes: int,
  debt_ratio: float,
  debt_rating: str,
  hotspots: [Hotspot],
  churn: [ChurnSpot],  // change hotspots from git history ([] outside git)
  churn_months: int,
  tests: model.TestStats,  // tests, test reach and coverage (set by the caller)
  scan: model.ScanInfo,    // when, and on which commit (set by the caller)
}

pub fn grade(score: int): str = if score >= 90 {
  "A"
} else if score >= 80 {
  "B"
} else if score >= 70 {
  "C"
} else if score >= 60 {
  "D"
} else {
  "F"
}

fn rating(ratio: float): str = if ratio <= 0.05 {
  "A"
} else if ratio <= 0.10 {
  "B"
} else if ratio <= 0.20 {
  "C"
} else if ratio <= 0.50 {
  "D"
} else {
  "E"
}

fn clamp(x: int): int = max(0, min(100, x))

/// Non-blank code lines.
pub fn loc(s: model.Source): int = if s.lang is model.Config {
  0
} else {
  s.code.filter(l => l.trim() != "").len()
}

pub fn summarize(
  root: str,
  path: str,
  srcs: [model.Source],
  fs_: [model.Finding],
  nfuncs: int,
): Summary {
  let total_loc = srcs.map(s => loc(s)).sum()
  let kloc = max(1.0, float(total_loc) / 1000.0)
  var cats: [CatScore] = []
  for c in model.CATEGORIES {
    let mine = fs_.filter(f => f.category == c)
    let penalty = mine.map(f => f.sev.weight()).sum()
    // Maintainability issues weigh half as much as security ones.
    let scale = if c == model.Security { 1.0 } else { 0.5 }
    var score = clamp(100 - int((float(penalty) * scale / kloc).round()))
    if c == model.Security {
      let worst = mine.map(f => f.sev.rank()).max() else 0
      let cap = if worst >= 4 {
        40
      } else if worst == 3 {
        65
      } else if worst == 2 {
        85
      } else {
        100
      }
      score = min(score, cap)
    }
    cats.push(CatScore {
      name: c.name(),
      key: c.key(),
      score,
      grade: grade(score),
      count: mine.len(),
      penalty,
    })
  }
  let weights = [0.35, 0.25, 0.20, 0.20]
  var weighted = 0.0
  for i in 0..4 { weighted += float(cats[i].score) * weights[i] }
  let overall = clamp(min(int(weighted.round()), cats[0].score + 15))

  var by_sev: {str: int} = {}
  for s in model.SEVERITIES { by_sev[s.name()] = fs_.filter(f => f.sev == s).len() }

  var langs: {str: int} = {}
  for s in srcs { langs[s.lang.name()] = (langs.get(s.lang.name()) else 0) + 1 }

  let debt = fs_.map(f => f.effort).sum()
  let ratio = if total_loc == 0 { 0.0 } else { float(debt) / (float(total_loc) * 30.0) }

  var per_file: {str: Hotspot} = {}
  for f in fs_ {
    let h = per_file.get(f.file) else Hotspot { file: f.file, penalty: 0, count: 0 }
    per_file[f.file] = Hotspot { penalty: h.penalty + f.sev.weight(), count: h.count + 1, ..h }
  }
  let hotspots = per_file
    .values()
    .filter(h => h.penalty > 0)
    .sort_by(h => (-h.penalty, h.file))
    .take(10)

  Summary {
    root,
    path,
    files: srcs.len(),
    loc: total_loc,
    functions: nfuncs,
    languages: langs,
    by_sev,
    cats,
    overall,
    grade: grade(overall),
    debt_minutes: debt,
    debt_ratio: ratio,
    debt_rating: rating(ratio),
    hotspots,
    churn: [],
    churn_months: 0,
    tests: model.NO_TESTS,
    scan: model.NO_SCAN,
  }
}

/// Change hotspots: files ranked by commits x complexity. `commits` and `authors` are keyed
/// by display path; `complexity` by display path too.
pub fn churn_spots(
  srcs: [model.Source],
  fs_: [model.Finding],
  commits: {str: int},
  authors: {str: int},
  complexity: {str: int},
): [ChurnSpot] {
  var counts: {str: int} = {}
  for f in fs_ { counts[f.file] = (counts.get(f.file) else 0) + 1 }
  srcs
    .map(s => {
      let c = commits.get(s.path) else 0
      let cx = complexity.get(s.path) else 0
      ChurnSpot {
        file: s.path,
        commits: c,
        authors: authors.get(s.path) else 0,
        complexity: cx,
        loc: loc(s),
        findings: counts.get(s.path) else 0,
        score: c * cx,
      }
    })
    .filter(h => h.score > 0 && h.commits > 1)
    .sort_by(h => (-h.score, h.file))
    .take(10)
}

/// "3d 4h", "5h 20m" or "40m" (8-hour days).
pub fn duration(minutes: int): str {
  let d = minutes / 480
  let h = (minutes % 480) / 60
  let m = minutes % 60
  if d > 0 { "{d}d {h}h" } else if h > 0 { "{h}h {m}m" } else { "{m}m" }
}

test "duration" {
  assert duration(40) == "40m"
  assert duration(125) == "2h 5m"
  assert duration(480 * 3 + 120) == "3d 2h"
}
