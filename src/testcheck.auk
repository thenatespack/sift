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

fn marked(lines: [str], i: int, marks: [str]): bool =
  (max(0, i - 3)..=i).any(k => marks.any(m => lines[k].contains(m)))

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
  for i in 0..src.code.len() {
    if !(src.tests.get(i) else false) || heads.contains(i) { continue }
    let t = src.code[i].trim()
    let skip = hit(js_skipped, t) || hit(word_skipped, t)
    if skip || hit(js_block, t) || hit(word_block, t) {
      out.push(TestBlock {
        name: quoted(src.lines[i]),
        start: i,
        end: block_end(src.code, i),
        skipped: skip || marked(src.lines, i, SKIP_MARKS),
      })
    }
  }
  // A skip call in the body (`t.Skip()`, `pytest.skip()`) skips it too.
  out.map(b => if b.skipped { b } else {
    TestBlock {
      skipped: (b.start..=min(b.end, src.code.len() - 1)).any(
        k => SKIP_CALLS.any(c => src.code[k].trim().starts_with(c) || src.code[k].contains(" " + c)),
      ),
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
    var calls_helper = false
    var always_true = false
    for k in b.start..=b.end {
      if k >= src.code.len() { break }
      let code = src.code[k]
      if hit(assert_re, code) { asserts.push(k) }
      if helpers.any(h => code.contains(h + "(")) { calls_helper = true }
      let raw = without_comment(src.lines[k], code)
      if hit(assert_re, code) && tautology(raw, true_re) {
        always_true = true
        out.push(finding(src, k, "test-tautology", model.Medium, model.Quality, "Assertion is always true, so it can't catch a bug; compare the code's result with the expected value", 10))
      }
      if k > b.start && swallows(src.code, k, b.end) {
        out.push(finding(src, k, "test-swallows-failures", model.Medium, model.Quality, "Empty error handler in a test: a failing assertion or call is caught and the test passes anyway; let it fail, or assert on the error", 10))
      }
    }
    if asserts.len() == 0 && !calls_helper {
      out.push(finding(src, b.start, "test-no-assert", model.Medium, model.Quality, "Test `{b.name}` asserts nothing, so it passes whatever the code does; check the result", 10))
    } else if asserts.len() > 0 && !calls_helper && !always_true &&
      asserts.all(k => {
        let t = src.code[k].trim().strip_suffix(";") else src.code[k].trim()
        // `assert False` is an explicit failure, not a weak check.
        hit(weak_re, t) && !["assert False", "assert false", "assert 0"].contains(t)
      }) {
      out.push(finding(src, asserts[0], "test-weak-assert", model.Low, model.Quality, "Test `{b.name}` only checks that a result exists, not that it's right; compare it with the expected value", 10))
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
