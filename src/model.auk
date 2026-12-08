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
