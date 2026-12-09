/// Test quality: finds the tests in test code and flags the ones that can't fail.
///   test-no-assert          a test that checks nothing: it passes whatever the code does
///   test-tautology          an assertion that is always true (`assert True`, `assertEquals(x, x)`)
///   test-weak-assert        every assertion only checks that something exists (`is not None`)
///   test-swallows-failures  an empty except/catch/rescue inside a test hides failures
///   test-skipped            a skipped or disabled test
/// Tests are `test_*`/`Test*` functions, functions marked `@Test`, `#[test]`, `[Fact]` and the
/// like, and `it(...)`/`test(...)`/`test "..." do` blocks, inside test code (see walk.auk).

pub struct TestBlock {
  name: str,
  start: int,  // 0-based line of the test's head
  end: int,    // 0-based last line of its body
  skipped: bool,
}

fn re(p: str): regex.Regex? = match regex.regex(p) {
  ok(r) => some(r)
  err(_) => none
}

fn hit(r: regex.Regex?, s: str): bool = match r {
  some(x) => x.is_match(s)
  none => false
}

/// `it(...)`, `test(...)` blocks (JavaScript, TypeScript, Jest/Vitest/Mocha).
let JS_BLOCK = r"^(it|test|specify)(\.(only|concurrent|each\([^)]*\)))?\s*\("
let JS_SKIPPED = r"^(xit|xtest|xspecify|it\.skip|test\.skip|it\.todo|test\.todo)\s*\("
/// `test "..." do` (Elixir), `it "..." do` (RSpec), `test "..." {` (Auk).
let WORD_BLOCK = r"""^(test|it|specify|scenario)\s+["']"""
let WORD_SKIPPED = r"""^(xit|xspecify|pending)\s+["']"""
/// Markers on the lines above a test head.
let ATTRS = [
  "#[test]",
  "#[tokio::test",
  "#[async_std::test",
  "@Test",
  "@ParameterizedTest",
  "@RepeatedTest",
  "[Fact",
  "[Theory",
  "[Test",
  "[TestMethod",
  "[TestCase",
]
let SKIP_MARKS = [
  "@skip",
  "@unittest.skip",
  "@pytest.mark.skip",
  "#[ignore",
  "@Disabled",
  "@Ignore",
  "[Ignore",
  "Skip =",
  "@tag :skip",
  "@tag skip:",
  "@moduletag :skip",
]
let SKIP_CALLS = [
  "t.Skip(",
  "t.SkipNow(",
  "t.Skipf(",
  "pytest.skip(",
  "self.skipTest(",
  "markTestSkipped(",
  "markTestIncomplete(",
  "throw XCTSkip(",
  "skip(",
]

/// A line that checks something: assertions, expectations, explicit failures.
let ASSERT = r"(^|[^\w.])(assert|refute)(\s|!|\(|_|\.)|(^|[^\w.])(assert\w+|refute\w+|expect\w*|verify\w*|check\w*|ensure\w*|XCTAssert\w*|XCTFail|fail|flunk|panic|must\w*|should\w*)!?\s*\(|\.(should|to|not_to|to_not|must_\w+|verify\w*)[\s(]|\.(toBe|toEqual|toStrictEqual|toHave|toThrow|toMatch|toContain|toBeCalled|rejects|resolves)|(^|[^\w])t\.(Error|Errorf|Fatal|Fatalf|Fail|FailNow)\(|(^|[^\w])(require|Assert|Assertions|Truth|assertThat)[.(]|pytest\.raises|assertRaises|assertThrows|should_panic|\.unwrap\(\)|\.expect\("
/// Assertions that only check that something exists or is truthy.
let WEAK = r"^(assert\s+[\w.]+\s*$|assert\s+.+\s+is\s+not\s+None\s*$|assert\s+.+\s*!=\s*(None|nil|null)\s*$|assert\s+[\w.]+\s*!=\s*nil\s*$|refute\s+is_nil\(|refute_nil|.*(assertIsNotNone|assertNotNull|assertNotNil|XCTAssertNotNil|assert\.NotNil|require\.NotNil|Assert\.IsNotNull|Assert\.NotNull)\s*\(|.*\.(toBeDefined|toBeTruthy|not\.toBeNull|not\.toBeUndefined)\(\s*\)|assert!\(\s*[\w.]+\.is_some\(\)\s*\))"

fn indent_of(s: str): int = s.len() - s.trim_start().len()

/// The last body line of a block that opens on line `i`: up to the first later line at the
/// head's indentation or less (included when it closes the block: `}`, `})`, `end`).
fn block_end(code: [str], i: int): int {
  // A `{` block: match braces (code lines have no string contents, so a multi-line string
  // whose text starts at column 0 doesn't end it).
  if code[i].trim_end().ends_with(r"{") {
    var depth = 0
    for j in i..code.len() {
      for c in code[j].chars() {
        if c == '{' { depth += 1 }
        if c == '}' { depth -= 1 }
      }
      if depth <= 0 && j > i { return j }
    }
    return code.len() - 1
  }
  let base = indent_of(code[i])
  var j = i + 1
  while j < code.len() {
    let l = code[j]
    if l.trim() != "" && indent_of(l) <= base {
      let t = l.trim()
      return if t.starts_with(r"}") || t.starts_with(")") || t == "end" || t.starts_with("end ") { j } else { j - 1 }
    }
    j += 1
  }
  code.len() - 1
}

/// A marker on line `i` or the three above it, as a whole word: `@pytest.mark.skip` but not
/// `@pytest.mark.skipif`, `@Disabled` but not `@DisabledOnOs` (those skip only sometimes).
fn marked(lines: [str], i: int, marks: [str]): bool =
  (max(0, i - 3)..=i).any(k => marks.any(m => has_word(lines[k], m)))

fn has_word(line: str, m: str): bool {
  var from = 0
  loop {
    let rest = line[from..line.len()]
    let at = rest.find(m) else { return false }
    let end = from + at + m.len()
    let next = if end < line.len() { line[end..end + 1] } else { "" }
    let last = m[m.len() - 1..m.len()]
    // A marker that ends in a letter must not run on into a longer name.
    if next == "" || !(next.chars()[0].is_alpha() || next.chars()[0].is_digit() || next == "_") ||
      !(last.chars()[0].is_alpha()) {
      return true
    }
    from = end
  }
}

/// Comments that say the test only checks the code runs: a deliberate smoke test.
let SMOKE = [
  "must not panic",
  "should not panic",
  "doesn't panic",
  "does not panic",
  "no panic",
  "must not crash",
  "should not crash",
  "doesn't crash",
  "does not crash",
  "should not throw",
  "must not throw",
  "doesn't throw",
  "does not throw",
  "smoke test",
]

/// The name of a Go test's `*testing.T` (or B, F) parameter.
fn context_param(head: str): str? {
  let k = head.find("*testing.") else { return none }
  let before = head[0..k].trim_end()
  let words = before.replace("(", " ").replace(",", " ").split(" ").filter(w => w != "")
  words.last()
}

/// A test that hands its context to another function (`run(t, testFoo)`, `check(t, got)`):
/// the checking happens there.
fn delegates(code: str, p: str): bool {
  let c = code.replace(" ", "")
  c.contains("({p},") || c.contains("({p})") || c.contains(",{p},") || c.contains(",{p})")
}

/// The quoted name of a block test, from its raw line.
fn quoted(raw: str): str {
  for q in ["\"", "'", "`"] {
    match raw.find(q) {
      some(a) => {
        let rest = raw[a + 1..raw.len()]
        match rest.find(q) {
          some(b) => return rest[0..b]
          none => {}
        }
      }
      none => {}
    }
  }
  "test"
}

fn is_test_fn(src: model.Source, f: model.Func): bool {
  let n = f.name
  let lang = src.lang.name()
  (n.starts_with("test") && (lang != "Go" || n.starts_with("Test"))) ||
    (lang == "Go" && n.starts_with("Test") && src.code[f.start].contains("testing.T")) ||
    marked(src.lines, f.start, ATTRS)
}

/// The tests in a file.
pub fn blocks(src: model.Source, fns: [model.Func]): [TestBlock] {
  if !src.tests.any(t => t) { return [] }
  let js_block = re(JS_BLOCK)
  let js_skipped = re(JS_SKIPPED)
  let word_block = re(WORD_BLOCK)
  let word_skipped = re(WORD_SKIPPED)
  var out: [TestBlock] = []
  var heads: {int: bool} = {}
  for f in fns {
    if (src.tests.get(f.start) else false) && is_test_fn(src, f) {
      heads[f.start] = true
      out.push(TestBlock {
        name: f.name,
        start: f.start,
        end: f.end,
        skipped: marked(src.lines, f.start, SKIP_MARKS),
      })
    }
  }
  // `it(...)` blocks in JavaScript and TypeScript; `test "..." do` in Elixir, Ruby and Auk.
  // Elsewhere a line starting `test(` is just a call (Go's table-test helpers).
  let lang = src.lang.name()
  let js = lang == "JavaScript" || lang == "TypeScript"
  let words = lang == "Elixir" || lang == "Ruby" || lang == "Auk"
  for i in 0..src.code.len() {
    if !(src.tests.get(i) else false) || heads.contains(i) || !(js || words) { continue }
    let t = src.code[i].trim()
    let skip = (js && hit(js_skipped, t)) || (words && hit(word_skipped, t))
    if skip || (js && hit(js_block, t)) || (words && hit(word_block, t)) {
      out.push(TestBlock {
        name: quoted(src.lines[i]),
        start: i,
        end: block_end(src.code, i),
        skipped: skip || marked(src.lines, i, SKIP_MARKS),
      })
    }
  }
  // A skip call at the top of the body (`t.Skip()`, `pytest.skip()`) skips it too; one inside
  // an `if` or `case` (`if testing.Short() { t.Skip() }`, per-OS skips) is ordinary.
  out.map(b => if b.skipped { b } else {
    let last = min(b.end, src.code.len() - 1)
    let body = (b.start + 1..=last).filter(k => src.code[k].trim() != "")
    let top = match body.first() {
      some(k) => indent_of(src.code[k])
      none => 0
    }
    TestBlock {
      skipped: body.any(k =>
        indent_of(src.code[k]) <= top &&
          SKIP_CALLS.any(c => src.code[k].trim().starts_with(c))),
      ..b,
    }
  }).sort_by(b => b.start)
}

/// The raw line without its trailing comment (code lines keep the raw line's positions).
fn without_comment(raw: str, code: str): str {
  let n = code.trim_end().len()
  if n <= raw.len() { raw[0..n] } else { raw }
}

/// Top-level comma-separated arguments.
fn args(s: str): [str] {
  var out: [str] = []
  var cur: [char] = []
  var depth = 0
  var quote = ' '
  for c in s.chars() {
    if quote != ' ' {
      cur.push(c)
      if c == quote { quote = ' ' }
      continue
    }
    if c == '"' || c == '\'' || c == '`' {
      quote = c
      cur.push(c)
    } else if c == '(' || c == '[' || c == '{' {
      depth += 1
      cur.push(c)
    } else if c == ')' || c == ']' || c == '}' {
      depth -= 1
      cur.push(c)
    } else if c == ',' && depth == 0 {
      out.push(str(cur).trim())
      cur = []
    } else {
      cur.push(c)
    }
  }
  if str(cur).trim() != "" { out.push(str(cur).trim()) }
  out
}

/// The text inside the parentheses that open right after `head` in `t`.
fn inside(t: str, head: str): str? {
  let k = t.find(head) else { return none }
  let rest = t[k + head.len()..t.len()]
  var depth = 1
  for i, c in rest.chars() {
    if c == '(' { depth += 1 }
    if c == ')' {
      depth -= 1
      if depth == 0 { return some(rest[0..i]) }
    }
  }
  none
}

fn literal(a: str): bool {
  let t = a.trim()
  t == "true" || t == "false" || t == "True" || t == "False" || t == "nil" || t == "None" ||
    t == "null" || int.parse(t.replace("_", "")) is ok(_) || float.parse(t) is ok(_) ||
    (t.len() >= 2 && (t.starts_with("\"") || t.starts_with("'") || t.starts_with("`")) &&
      t.ends_with(t[0..1]) && !t.contains(r"{") && !t.contains("$"))
}

/// The same expression on both sides, with nothing in it that could differ between calls.
fn same(a: str, b: str): bool {
  let x = a.replace(" ", "")
  let y = b.replace(" ", "")
  x != "" && x == y && (literal(a) || !x.contains("("))
}

let TRUE_RE = r"^(assert|assert!|self\.assertTrue|assertTrue|XCTAssertTrue|assert\.ok|assert\.True|require\.True|Assert\.IsTrue|Assert\.True)\s*\(?\s*(t\s*,\s*)?(True|true|1|!false|not\s+False)\s*\)?\s*;?\s*$|^expect\(\s*(true|1)\s*\)\.(toBe\(\s*(true|1)\s*\)|toBeTruthy\(\s*\)|toEqual\(\s*(true|1)\s*\))\s*;?\s*$"

let EQUAL_CALLS = [
  "assert_eq!(",
  "assertEquals(",
  "assertEqual(",
  "assert_equal(",
  "XCTAssertEqual(",
  "assert.equal(",
  "assert.strictEqual(",
  "assert.deepEqual(",
  "assert.deepStrictEqual(",
  "assert.Equal(",
  "require.Equal(",
  "Assert.AreEqual(",
  "Assert.Equal(",
  "assertSame(",
  "self.assertEqual(",
]

/// An assertion that can't fail: a constant truth, or the same thing compared with itself.
pub fn tautology(line: str, true_re: regex.Regex?): bool {
  let t = line.trim().strip_suffix(";") else line.trim()
  if hit(true_re, t) { return true }
  for head in EQUAL_CALLS {
    match inside(t, head) {
      some(body) => {
        var xs = args(body)
        // testify passes `t` first; JUnit 4 can take a message first.
        if xs.len() >= 3 && (xs[0] == "t" || (xs[0].starts_with("\"") && head == "assertEquals(")) {
          xs = xs[1..xs.len()]
        }
        if xs.len() >= 2 && same(xs[0], xs[1]) { return true }
      }
      none => {}
    }
  }
  match inside(t, "expect(") {
    some(a) => for m in [").toBe(", ").toEqual(", ").toStrictEqual("] {
      match inside(t, m) {
        some(b) => if same(a, b) { return true }
        none => {}
      }
    }
    none => {}
  }
  // `assert a == b` (Python, Elixir, Auk, Ruby minitest's assert): keyword form.
  for kw in ["assert ", "assert("] {
    match t.strip_prefix(kw) {
      some(rest) => {
        let body = rest.strip_suffix(")") else rest
        for op in [" === ", " == "] {
          match body.find(op) {
            some(k) => if same(body[0..k], body[k + op.len()..body.len()]) { return true }
            none => {}
          }
        }
      }
      none => {}
    }
  }
  false
}

/// An empty handler on line `i`: `except: pass`, `catch (e) {}`, a rescue that returns nil.
fn swallows(code: [str], i: int, end: int): bool {
  let t = code[i].trim()
  let next = if i + 1 <= end { code[i + 1].trim() } else { "" }
  if t.starts_with("except") && t.ends_with(":") && next == "pass" { return true }
  if t.starts_with("except") && t.ends_with(": pass") { return true }
  let c = t.replace(" ", "")
  if c.contains(r"catch{}") || (c.contains("catch(") && c.ends_with(r"){}")) ||
    c.contains(r".catch(()=>{})") {
    return true
  }
  if c.starts_with(r"}catch") && c.ends_with(r"{") && next == r"}" { return true }
  if (t == "rescue" || t.starts_with("rescue ")) &&
    ["nil", "_ -> nil", "_ -> :ok", "_e -> nil", "end"].contains(next) {
    return true
  }
  false
}

fn finding(src: model.Source, line: int, rule: str, sev: model.Sev, cat: model.Category, msg: str, effort: int): model.Finding =
  model.Finding {
    rule,
    category: cat,
    sev,
    file: src.path,
    line: line + 1,
    message: msg,
    snippet: (src.lines.get(line) else "").trim(),
    effort,
  }

/// Test-quality findings for one file.
pub fn check(src: model.Source, fns: [model.Func]): [model.Finding] {
  let tests = blocks(src, fns)
  if tests.len() == 0 { return [] }
  let assert_re = re(ASSERT)
  let weak_re = re(WEAK)
  let true_re = re(TRUE_RE)
  // Helpers in this file that assert (`check_total(t, got)`): calling one counts as asserting.
  let heads = tests.map(b => b.start)
  let helpers = fns.filter(f => !heads.contains(f.start) && (src.tests.get(f.start) else false)).filter(
    f => (f.start + 1..=f.end).any(k => k < src.code.len() && hit(assert_re, src.code[k])),
  ).map(f => f.name)
  var out: [model.Finding] = []
  for b in tests {
    if b.skipped {
      out.push(finding(src, b.start, "test-skipped", model.Info, model.Debt, "Test `{b.name}` is skipped; fix it or delete it", 15))
      continue
    }
    var asserts: [int] = []
    let ctx = context_param(src.code[b.start])
    var calls_helper = false
    var smoke = false
    var always_true = false
    for k in b.start..=b.end {
      if k >= src.code.len() { break }
      let code = src.code[k]
      if hit(assert_re, code) { asserts.push(k) }
      if helpers.any(h => code.contains(h + "(")) { calls_helper = true }
      match ctx {
        some(p) => {
          // On the head line, only what follows its `{`: `func TestX(t *testing.T) { run(t, x) }`.
          let part = if k == b.start { match code.find(r"{") {
            some(at) => code[at + 1..code.len()]
            none => ""
          } } else { code }
          if delegates(part, p) { calls_helper = true }
        }
        none => {}
      }
      let note = (src.comments.get(k) else "").lower()
      if SMOKE.any(w => note.contains(w)) { smoke = true }
      let raw = without_comment(src.lines[k], code)
      if hit(assert_re, code) && tautology(raw, true_re) {
        always_true = true
        out.push(finding(src, k, "test-tautology", model.Medium, model.Quality, "Assertion is always true, so it can't catch a bug; compare the code's result with the expected value", 10))
      }
      if k > b.start && swallows(src.code, k, b.end) {
        out.push(finding(src, k, "test-swallows-failures", model.Medium, model.Quality, "Empty error handler in a test: a failing assertion or call is caught and the test passes anyway; let it fail, or assert on the error", 10))
      }
    }
    if asserts.len() == 0 && !calls_helper && !smoke {
      out.push(finding(src, b.start, "test-no-assert", model.Medium, model.Quality, "Test `{b.name}` asserts nothing, so it passes whatever the code does; check the result", 10))
    } else if asserts.len() > 0 && !calls_helper && !always_true &&
      asserts.all(k => {
        let t = src.code[k].trim().strip_suffix(";") else src.code[k].trim()
        // `assert False` is an explicit failure, not a weak check.
        hit(weak_re, t) && !["assert False", "assert false", "assert 0"].contains(t)
      }) {
      out.push(finding(src, asserts[0], "test-weak-assert", model.Low, model.Quality, "Test `{b.name}` only checks that a result exists, not that it's right; compare it with the expected value", 10))
    }
    out = out + more(src, b, asserts)
  }
  out + duplicates(src, tests)
}

/// The current time, in the usual libraries.
let NOW = [
  "time.time()",
  "datetime.now(",
  "datetime.utcnow(",
  "date.today(",
  "Date.now(",
  "new Date()",
  "time.Now()",
  "System.currentTimeMillis(",
  "Instant.now(",
  "LocalDateTime.now(",
  "LocalDate.now(",
  "DateTime.Now",
  "DateTime.UtcNow",
  "DateTime.utc_now(",
  "Time.now",
  "SystemTime::now(",
  "Utc::now(",
]
let RANDOM = [
  "random.random(",
  "random.randint(",
  "random.choice(",
  "Math.random(",
  "rand.Int",
  "rand.Float",
  "Random()",
  "rand::random",
  "thread_rng(",
  "uuid4(",
  "uuid.v4(",
  "crypto.randomUUID(",
  "UUID.randomUUID(",
  ":rand.uniform(",
]
/// Setups that make time or randomness repeatable.
let CONTROLLED = [
  "freeze_time",
  "freezegun",
  "time_machine",
  "useFakeTimers",
  "setSystemTime",
  "mockdate",
  "MockDate",
  "Clock.fixed",
  "FakeTimeProvider",
  "seed(",
  "Seed(",
  "seed_from_u64",
  "SeedableRng",
]
/// HTTP calls; with a literal external URL they reach a real server.
let HTTP_CALLS = [
  "requests.get(",
  "requests.post(",
  "requests.put(",
  "requests.delete(",
  "httpx.get(",
  "httpx.post(",
  "urlopen(",
  "fetch(",
  "axios.get(",
  "axios.post(",
  "http.Get(",
  "http.Post(",
  "reqwest::get(",
  "HTTPoison.get(",
  "Req.get(",
  "Net::HTTP.get(",
  "HttpClient",
]
/// HTTP mocking and recording libraries: with one in the file, calls don't leave the machine.
let HTTP_MOCKS = [
  "responses",
  "requests_mock",
  "httpretty",
  "respx",
  "vcr",
  "betamax",
  "nock",
  "msw",
  "fetchMock",
  "fetch-mock",
  "jest.mock",
  "vi.mock",
  "httptest",
  "gock",
  "WireMock",
  "MockWebServer",
  "Bypass",
  "webmock",
  "mockito",
  "wiremock",
]
let SNAPSHOT = [
  "toMatchSnapshot(",
  "toMatchInlineSnapshot(",
  "assert_snapshot!(",
  "assert_debug_snapshot!(",
  "assert_json_snapshot!(",
  "assert_match_snapshot",
  "snapshot.assert_match(",
  "snapshot ==",
  "== snapshot",
  "Verify(",
  "Approvals.verify(",
]

fn local_url(line: str): bool =
  ["localhost", "127.0.0.1", "0.0.0.0", "[::1]", ".test", ".local", "example.com", "example.org", "$" + r"{", r"{base", r"{url", r"{server"].any(x => line.contains(x))

/// The name a line assigns: `x = ...`, `let x = ...`, `x := ...`, `const x = ...`.
fn assigned(code: str): str? {
  var t = code.trim()
  for kw in ["let ", "const ", "var ", "val ", "mut "] { t = t.strip_prefix(kw) else t }
  let k = t.find("=") else { return none }
  if t[k + 1..min(k + 2, t.len())] == "=" { return none }  // ==
  let name = t[0..k].trim().strip_suffix(":") else t[0..k].trim()
  if name != "" && name.chars().all(c => c.is_alpha() || c.is_digit() || c == '_') { some(name) } else { none }
}

/// Mocks with a fixed result: `patch("app.total", return_value=3)`, `total.return_value = 3`,
/// `jest.spyOn(cart, "total").mockReturnValue(3)`, `when(repo.total()).thenReturn(3)`.
fn mocked_name(raw: str): str? {
  let fixed = ["return_value", "mockReturnValue", "mockResolvedValue", "mockImplementation", "thenReturn", "Returns("].any(x => raw.contains(x))
  if !fixed { return none }
  for (open, close) in [("patch(\"", "\""), ("patch('", "'"), ("patch.object(", ")"), ("spyOn(", ")"), ("when(", "(")] {
    match raw.find(open) {
      some(k) => {
        let rest = raw[k + open.len()..raw.len()]
        let e = rest.find(close) else rest.len()
        // The last dotted or quoted part names the function.
        let target = rest[0..e].replace("\"", "").replace("'", "").replace(" ", "")
        let parts = target.split(",").last() else target
        let name = parts.split(".").last() else parts
        if name.len() >= 2 { return some(name) }
      }
      none => {}
    }
  }
  match raw.find(".return_value") {
    some(k) => {
      let before = raw[0..k].trim()
      let name = before.split(".").last() else before
      if name.len() >= 2 && name.chars().all(c => c.is_alpha() || c.is_digit() || c == '_') { some(name) } else { none }
    }
    none => none
  }
}

/// Checks on a test's body beyond whether it asserts.
fn more(src: model.Source, b: TestBlock, asserts: [int]): [model.Finding] {
  var out: [model.Finding] = []
  let file_text = src.lines.join("\n")
  let last = min(b.end, src.code.len() - 1)
  let body = (b.start..=last)
  // Time and randomness reaching an assertion, with nothing in the file pinning them.
  if !CONTROLLED.any(c => file_text.contains(c)) {
    var tainted: [str] = []
    // Code lines (no string contents), so a call named in a message doesn't count.
    let clock = (c: str) => NOW.any(n => c.contains(n)) || RANDOM.any(n => c.contains(n))
    for k in body {
      let c = src.code[k]
      // Only a name assigned straight from the call: `started = time.time()`.
      match assigned(c) {
        some(n) => {
          let eq = c.find("=") else 0
          let rhs = c[eq + 1..c.len()].trim()
          if NOW.any(x => rhs.starts_with(x)) || RANDOM.any(x => rhs.starts_with(x)) { tainted.push(n) }
        }
        none => {}
      }
    }
    for k in asserts {
      let c = src.code[k]
      let ws = c.replace("(", " ").replace(")", " ").replace(",", " ").replace(".", " ").split(" ")
      if clock(c) || tainted.any(n => ws.contains(n)) {
        out.push(finding(src, k, "test-nondeterministic", model.Low, model.Quality, "Assertion depends on the current time or a random value, so the test can pass or fail from run to run; freeze the clock or seed the generator", 15))
        break
      }
    }
  }
  // A real server.
  if !HTTP_MOCKS.any(m => file_text.contains(m)) {
    for k in body {
      let c = src.lines[k]
      if HTTP_CALLS.any(h => c.contains(h)) && (c.contains("\"http") || c.contains("'http") || c.contains("`http")) && !local_url(c) {
        out.push(finding(src, k, "test-real-network", model.Low, model.Quality, "Test calls a real server: it's slow, fails when the network or that service does, and can't test error cases; mock the HTTP layer or record responses", 20))
        break
      }
    }
  }
  // A mock with a fixed result, then an assertion on calling that very function.
  var mocked: [str] = []
  for k in body {
    match mocked_name(src.lines[k]) {
      some(n) => mocked.push(n)
      none => {}
    }
  }
  if mocked.len() > 0 {
    for k in asserts {
      let c = src.code[k]
      match mocked.filter(n => c.contains(n + "(")).first() {
        some(n) => {
          out.push(finding(src, k, "test-mocks-subject", model.Medium, model.Quality, "Asserts on `{n}`, which this test replaced with a mock that returns a fixed value: it checks the mock, not the code; mock what `{n}` depends on instead", 15))
          break
        }
        none => {}
      }
    }
  }
  // Only snapshots.
  if asserts.len() > 0 && asserts.all(k => SNAPSHOT.any(x => src.lines[k].contains(x))) {
    out.push(finding(src, asserts[0], "test-snapshot-only", model.Info, model.Quality, "Test `{b.name}` only compares with a snapshot: a wrong snapshot gets updated without being read; also check the values that matter", 10))
  }
  out
}

/// Tests in one file with the same body (two or more lines): a copy where something was
/// meant to change.
fn duplicates(src: model.Source, tests: [TestBlock]): [model.Finding] {
  var seen: {str: TestBlock} = {}
  var out: [model.Finding] = []
  for b in tests {
    let last = min(b.end, src.code.len() - 1)
    let lines = (b.start + 1..=last).map(k => src.lines[k].trim()).filter(l => l != "" && l != r"}" && l != "end" && l != r"});" && l != ")")
    if lines.len() < 2 { continue }
    let key = lines.join("\n")
    match seen.get(key) {
      some(first) => out.push(finding(src, b.start, "test-duplicate", model.Low, model.Quality, "Test `{b.name}` has the same body as `{first.name}` (line {first.start + 1}): one of them adds nothing, or something was meant to differ", 10))
      none => seen[key] = b
    }
  }
  out
}

fn src_of(name: str, text: str): model.Source {
  let s = walk.from_text(name, name, text, ext.builtin().langs)
  model.Source { tests: s.lines.map(_ => true), ..s }
}

fn rules_in(name: str, text: str): [str] {
  let s = src_of(name, text)
  check(s, funcs.find(s)).map(f => "{f.line}:{f.rule}")
}

test "flaky, networked, mocked, snapshot and duplicate tests" {
  let py = rules_in(
    "tests/test_more.py",
    r"""
import requests
from unittest.mock import patch

def test_expiry():
    token = make_token()
    started = time.time()
    assert token.expires > started

def test_remote():
    r = requests.get("https://api.github.com/repos/x")
    assert r.status_code == 200

def test_local():
    r = requests.get("http://localhost:8000/health")
    assert r.status_code == 200

def test_total_mocked():
    with patch("app.cart.total", return_value=30):
        assert total([10, 20]) == 30

def test_a():
    cart = Cart()
    assert cart.total() == 0

def test_b():
    cart = Cart()
    assert cart.total() == 0
""",
  )
  assert py == [
    "7:test-nondeterministic",
    "10:test-real-network",
    "19:test-mocks-subject",
    "25:test-duplicate",
  ]
  let js = rules_in(
    "src/view.test.js",
    r"""
it("renders", () => {
  const tree = render(<View />);
  expect(tree).toMatchSnapshot();
});
it("renders with fake time", () => {
  expect(render(<View />)).toEqual(view);
});
""",
  )
  assert js == ["3:test-snapshot-only"]
  // Frozen time: fine.
  let frozen = rules_in(
    "tests/test_clock.py",
    r"""
from freezegun import freeze_time

@freeze_time("2024-01-01")
def test_now():
    assert stamp() == time.time()
""",
  )
  assert frozen == []
  let go = rules_in(
    "net/conn_test.go",
    r"""
package net

func TestDeadline(t *testing.T) {
	if err = c.SetDeadline(time.Now()); err != nil {
		t.Fatalf("SetDeadline(time.Now()) err: %v", err)
	}
}
""",
  )
  assert go == []
}

test "tautologies" {
  let t = re(TRUE_RE)
  assert tautology("assert True", t)
  assert tautology("    assert true", t)
  assert tautology("expect(true).toBe(true);", t)
  assert tautology("self.assertTrue(True)", t)
  assert tautology("assertEquals(total, total);", t)
  assert tautology("assert_eq!(1, 1);", t)
  assert tautology("assert.Equal(t, \"a\", \"a\")", t)
  assert tautology("expect(x).toEqual(x)", t)
  assert tautology("assert x == x", t)
  assert !tautology("assert total(cart) == 30", t)
  assert !tautology("assertEquals(expected, actual)", t)
  assert !tautology("expect(rand()).toBe(rand())", t)
  assert !tautology("assert_eq!(parse(\"1\"), 1);", t)
}

test "python tests" {
  let r = rules_in(
    "tests/test_cart.py",
    r"""
import pytest

def test_total():
    assert total([1, 2]) == 3

def test_runs():
    total([1, 2])

def test_always():
    assert True

def test_exists():
    result = total([1])
    assert result is not None

def test_swallow():
    try:
        assert total([]) == 0
    except Exception:
        pass

@pytest.mark.skip(reason="flaky")
def test_later():
    assert total([5]) == 5

def check_total(items, want):
    assert total(items) == want

def test_helper():
    check_total([1], 1)
""",
  )
  assert r == [
    "6:test-no-assert",
    "10:test-tautology",
    "14:test-weak-assert",
    "19:test-swallows-failures",
    "23:test-skipped",
  ]
}

test "javascript and elixir tests" {
  let js = rules_in(
    "cart.test.js",
    r"""
describe("cart", () => {
  it("adds", () => {
    expect(add(1, 2)).toBe(3);
  });
  it("does nothing", () => {
    add(1, 2);
  });
  test("always", () => {
    expect(true).toBe(true);
  });
  it.skip("later", () => {
    expect(add(1, 1)).toBe(2);
  });
});
""",
  )
  assert js == ["5:test-no-assert", "9:test-tautology", "11:test-skipped"]
  let node = rules_in(
    "test/price.test.js",
    r"""
test("adds", () => {
  assert.strictEqual(total([1]), 1);
});
test("always", () => {
  assert.ok(true);
});
""",
  )
  assert node == ["5:test-tautology"]
  let auk = rules_in(
    "src/thing_test.auk",
    ["test \"parses\" " + r"{", "  let c = parse(r\"\"\"", "key = 1", "\"\"\")", "  assert c.key == 1", r"}", ""].join("\n"),
  )
  assert auk == []
  let ex = rules_in(
    "test/cart_test.exs",
    r"""
defmodule CartTest do
  use ExUnit.Case

  test "adds" do
    assert Cart.add(1, 2) == 3
  end

  test "runs" do
    Cart.add(1, 2)
  end

  test "always" do
    assert true
  end
end
""",
  )
  assert ex == ["8:test-no-assert", "13:test-tautology"]
}

test "go and rust tests" {
  let go = rules_in(
    "cart_test.go",
    r"""
package cart

import "testing"

func TestAdd(t *testing.T) {
	if Add(1, 2) != 3 {
		t.Errorf("wrong")
	}
}

func TestRuns(t *testing.T) {
	Add(1, 2)
}
""",
  )
  assert go == ["11:test-no-assert"]
  let go2 = rules_in(
    "net/conn_test.go",
    r"""
package net

func TestDelegates(t *testing.T) {
	run(t, testDelegates, modes)
}

func TestOneLine(t *testing.T) { run(t, testOneLine) }

func TestTable(t *testing.T) {
	test := func(in string) {
		if Parse(in) == nil {
			t.Errorf("nil for %q", in)
		}
	}
	test("a")
	test("b")
}

func TestShort(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	if Dial() == nil {
		t.Fatal("no conn")
	}
}

func TestNoPanic(t *testing.T) {
	Parse("x") // must not panic
}

func TestLater(t *testing.T) {
	t.Skip("broken, see #12")
	Dial()
}
""",
  )
  assert go2 == ["32:test-skipped"]
  let py = rules_in(
    "tests/test_os.py",
    r"""
@pytest.mark.skipif(sys.platform == "win32", reason="posix")
def test_posix():
    assert run() == 0
""",
  )
  assert py == []
  let rs = rules_in(
    "tests/cart.rs",
    r"""
#[test]
fn adds() {
    assert_eq!(add(1, 2), 3);
}

#[test]
fn runs() {
    add(1, 2);
}

#[test]
#[ignore]
fn later() {
    assert_eq!(add(1, 1), 2);
}
""",
  )
  assert rs == ["7:test-no-assert", "13:test-skipped"]
}
