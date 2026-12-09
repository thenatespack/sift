/// Shared types for the Sift analyzer: languages, categories, severities and findings.

pub enum Lang { Python, JavaScript, TypeScript, Auk, Rust, Config, Custom(spec: LangSpec) }

/// A language defined by an extension file (see ext.auk and README "Extensions").
pub struct LangSpec {
  name: str,
  extensions: [str],  // ".go", or exact file names like "Jenkinsfile"
  line_comment: str,  // "" if none
  block_open: str,    // "" if none
  block_close: str,
  quotes: [str],       // string delimiters, e.g. "\"", "'", "`", "\"\"\""
  multiline: [str],    // the delimiters whose strings may span lines
  raw: [str],          // the delimiters whose strings have no \ escapes
  decisions: [str],    // keywords ("if") and operators ("&&") that add a branch
  fn_pattern: str,     // regex on a trimmed code line that starts a function
  fn_group: int,       // its capture group holding the function's name
  body: str,           // "braces" or "indent"
  self_params: [str],  // receiver parameters not counted ("self", "this")
  test_files: [str],   // path fragments marking test files ("_test.go")
  source: str,         // the extension file it came from
}

pub enum Category { Security, Quality, Smell, Debt }

pub enum Sev { Info, Low, Medium, High, Critical }

/// One problem found in one place.
pub struct Finding {
  rule: str,
  category: Category,
  sev: Sev,
  file: str,
  line: int,  // 1-based; 0 means "the whole file"
  message: str,
  snippet: str,
  effort: int,  // estimated minutes to fix
}

/// A file loaded for analysis. `code` is the source with comments and string contents
/// removed (so keyword checks don't fire inside strings); `comments` holds the comment text.
pub struct Source {
  path: str,
  lang: Lang,
  lines: [str],
  code: [str],
  comments: [str],
  tests: [bool],  // per line: is this test code (a test file, or an Auk `test` block)?
}

/// A function or method found in a file, with its metrics.
pub struct Func {
  name: str,
  start: int,  // 0-based line index of the signature
  end: int,    // 0-based line index of the last body line
  params: int,
  complexity: int,
  depth: int,
}

pub fn name(l: Lang): str = match l {
  Python => "Python"
  JavaScript => "JavaScript"
  TypeScript => "TypeScript"
  Auk => "Auk"
  Rust => "Rust"
  Custom(spec) => spec.name
  Config => "Config"
}
pub fn name(c: Category): str = match c {
  Security => "Security"
  Quality => "Quality"
  Smell => "Code smell"
  Debt => "Tech debt"
}

pub fn key(c: Category): str = match c {
  Security => "security"
  Quality => "quality"
  Smell => "smell"
  Debt => "debt"
}

pub fn name(s: Sev): str = match s {
  Info => "info"
  Low => "low"
  Medium => "medium"
  High => "high"
  Critical => "critical"
}

pub fn rank(s: Sev): int = match s {
  Info => 0
  Low => 1
  Medium => 2
  High => 3
  Critical => 4
}

pub fn sev_of(s: str): Sev? = match s.lower() {
  "info" => some(Info)
  "low" => some(Low)
  "medium" => some(Medium)
  "high" => some(High)
  "critical" => some(Critical)
  _ => none
}

/// Penalty points a finding costs its category's score.
pub fn weight(s: Sev): int = match s {
  Info => 0
  Low => 1
  Medium => 4
  High => 10
  Critical => 25
}

pub let CATEGORIES: [Category] = [Security, Quality, Smell, Debt]
pub let SEVERITIES: [Sev] = [Critical, High, Medium, Low, Info]

/// Line coverage for one file, from a coverage report.
pub struct FileCoverage { path: str, lines: int, covered: int, percent: float }

/// What a coverage report says about the scanned files.
pub struct CoverageStats {
  sources: [str],      // the report files read
  lines: int,          // executable lines in scanned files the report covers
  covered: int,
  percent: float,
  files_matched: int,  // scanned code files found in the report
  files_missing: int,  // scanned code files the report doesn't mention
  diff_lines: int,     // with --since/--staged: changed executable lines
  diff_covered: int,
  diff_percent: float,
  files: [FileCoverage],  // least covered first (at most 20)
  stale: int,          // scanned code files changed after the report was written
}

/// Mutation testing results: of the changes a mutation tool made, how many the tests caught.
pub struct MutationStats {
  sources: [str],
  killed: int,    // caught by a failing test (or a timeout)
  survived: int,  // no test failed, or no test ran the line
  score: float,   // killed / all, percent
}

/// A function's risk: complex, little of it run by the tests, and changed often.
pub struct FuncRisk {
  file: str,
  name: str,
  line: int,
  complexity: int,
  covered: float,  // percent of its body the tests run; -1 without a coverage report
  tested: bool,    // named in test code (the estimate without a report)
  commits: int,    // commits touching its file recently (0 outside git)
  risk: int,       // complexity x untested share x (1 + commits), for ranking
}

/// The project's tests, and how much of the code they reach.
pub struct TestStats {
  test_files: int,
  tests: int,
  skipped: int,
  functions: int,             // functions outside test code
  referenced: int,            // ... named somewhere in test code
  referenced_percent: float,
  coverage: CoverageStats?,   // from a coverage report, when there is one
  risky: [FuncRisk],          // the riskiest functions, most first (at most 15)
  mutation: MutationStats?,   // from a mutation testing report, when there is one
}

pub let NO_TESTS = TestStats {
  test_files: 0,
  tests: 0,
  skipped: 0,
  functions: 0,
  referenced: 0,
  referenced_percent: 0.0,
  coverage: none,
  risky: [],
  mutation: none,
}

/// When a scan ran and on which commit, so a report can be tied to the code it describes.
pub struct ScanInfo {
  time: str,          // UTC, ISO 8601 ("2026-12-08T18:50:12Z"); "" when not recorded
  commit: str,        // full HEAD hash, "" outside git
  short_commit: str,
  branch: str,        // "" when detached and not known from CI
  dirty: bool,        // tracked files had uncommitted changes: the scan isn't exactly `commit`
}

pub let NO_SCAN = ScanInfo { time: "", commit: "", short_commit: "", branch: "", dirty: false }
