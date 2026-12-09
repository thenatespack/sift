/// The scan cache: each file's own findings and functions from the last run, kept in
/// `.sift/cache/scan.json` under the scanned folder, and reused when the file's text and every
/// setting that affects the analysis (Sift's version, rules, languages, limits) are unchanged.
/// Cross-file checks (duplicates, dead code, suppressions) are cheap and always rerun.
/// `--no-cache` or `cache = false` in .sift.toml turn it off; deleting the folder is safe.

pub let DIR = ".sift/cache"
let FILE = "scan.json"

pub struct Entry {
  hash: str,  // of the file's text
  findings: [model.Finding],
  fns: [model.Func],
}

struct Stored {
  key: str,  // the settings it was made with
  files: {str: Entry},
}

/// Two independent 32-bit FNV-1a hashes: 64 bits, stable across runs and machines.
fn fnv2(s: str): str {
  var a = 2166136261
  var b = 0x811c9dc5 ^ 0x5bd1e995
  for x in s.bytes() {
    a = (a ^ x) *% 16777619 & 0xffffffff
    b = (b ^ x) *% 16777619 & 0xffffffff
    b = (b ^ (b >> 13)) & 0xffffffff
  }
  "{a:08x}{b:08x}"
}

/// A file's content hash; the path and language are part of it, since both change the result.
pub fn hash(s: model.Source): str = fnv2("{s.path}\n{s.lang.name()}\n" + s.lines.join("\n"))

/// Bump when built-in per-file checks change, so cached results from older checks are dropped.
let CHECKS_REVISION = "4"  // 2: test-quality checks; 3: fewer false positives; 4: more test checks, generated files, overrides

/// Everything besides a file's text that changes its analysis.
pub fn key(reg: ext.Registry, lim: checks.Limits): str {
  let rs = Value.List(ext.all_rules(reg).map(r => r.to_value()))
  let ls = Value.List(reg.langs.map(l => l.to_value()))
  fnv2("{report.VERSION}/{CHECKS_REVISION}\n{json.str(rs)}\n{json.str(ls)}\n{json.str(lim.to_value())}")
}

/// The cached entries for `key` in the scanned folder `root`, or none.
pub fn load(root: str, key: str): {str: Entry} uses fs {
  let path = "{root}/{DIR}/{FILE}"
  if !fs.exists(path) { return {} }
  let text = fs.read(path) else { return {} }
  let st: Stored = json.decode(text) else { return {} }
  if st.key == key { st.files } else { {} }
}

/// Saves this run's entries (replacing the old cache). A failure is not an error: the cache
/// only saves time.
pub fn save(root: str, key: str, files: {str: Entry}) uses fs {
  let dir = "{root}/{DIR}"
  match init.mkdirs(dir) {
    ok(_) => {}
    err(_) => return
  }
  // Keep the cache out of version control without touching the project's .gitignore.
  if !fs.exists("{dir}/.gitignore") {
    fs.write("{dir}/.gitignore", "*\n") else {}
  }
  fs.write("{dir}/{FILE}", json.encode(Stored { key, files })) else {}
}

test "hashes are stable and content-sensitive" {
  let a = walk.from_text("a.py", "a.py", "x = 1\n", [])
  let b = walk.from_text("a.py", "a.py", "x = 2\n", [])
  assert hash(a) == hash(a)
  assert hash(a) != hash(b)
  assert hash(a).len() == 16
}

test "the key follows the settings" {
  let reg = ext.builtin()
  assert key(reg, checks.DEFAULT_LIMITS) == key(reg, checks.DEFAULT_LIMITS)
  assert key(reg, checks.DEFAULT_LIMITS) !=
    key(reg, checks.Limits { complexity: 3, ..checks.DEFAULT_LIMITS })
}
