/// Splits source lines into code (string contents blanked, comments removed) and comment text,
/// so later checks can look at one without being fooled by the other.

struct Syntax {
  line_comment: str,   // "#" or "//"; "" for none
  block_open: str,     // "/*"; "" for none
  block_close: str,    // "*/"
  quotes: [str],       // string delimiters, longest first
  multiline: [str],    // delimiters whose strings may span lines
  raw: [str],          // delimiters whose strings have no \ escapes
  raw_prefix: bool,    // Auk r"..." strings, where \ is not an escape
  interp: str,         // what opens an interpolation inside a string: "{" (Auk), "${" (JS)
  rust: bool,          // Rust: 'a lifetimes, r#"..."# raw strings
  word_comment: bool,  // the comment marker only counts at a word's start (shell, YAML: `$#`, `a#b`)
}

fn plain(
  line_comment: str,
  block_open: str,
  block_close: str,
  quotes: [str],
  multiline: [str],
): Syntax = Syntax {
  line_comment,
  block_open,
  block_close,
  quotes,
  multiline,
  raw: [],
  raw_prefix: false,
  interp: "",
  rust: false,
  word_comment: false,
}

fn syntax(lang: model.Lang): Syntax? = match lang {
  Python => some(plain("#", "", "", ["\"\"\"", "'''", "\"", "'"], ["\"\"\"", "'''"]))
  JavaScript | TypeScript =>
    some(Syntax { interp: r"${", ..plain("//", "/*", "*/", ["\"", "'", "`"], ["`"]) })
  Auk => some(Syntax {
    raw_prefix: true,
    interp: r"{",
    ..plain("//", "/*", "*/", ["\"\"\"", "\"", "'"], ["\"\"\""]),
  })
  Rust => some(Syntax { rust: true, ..plain("//", "/*", "*/", ["\"", "'"], ["\""]) })
  Custom(sp) => some(Syntax {
    raw: sp.raw,
    word_comment: sp.line_comment == "#",
    ..plain(
      sp.line_comment,
      sp.block_open,
      sp.block_close,
      sp.quotes.sort_by(q => -q.len()),
      sp.multiline,
    ),
  })
  Config => none
}

fn ident(c: char): bool = c.is_alpha() || c.is_digit() || c == '_'

/// Rust raw string at i (`r"`, `r#"`, `br##"` ...): the closing delimiter and the opening's length.
fn rust_raw(cs: [char], i: int): (str, int)? {
  if cs[i] != 'r' { return none }
  if i > 0 && ident(cs[i - 1]) && !(cs[i - 1] == 'b' && (i < 2 || !ident(cs[i - 2]))) {
    return none
  }
  var j = i + 1
  while j < cs.len() && cs[j] == '#' { j += 1 }
  if j >= cs.len() || cs[j] != '"' { return none }
  let hashes = j - i - 1
  some(("\"" + "#".repeat(hashes), j - i + 1))
}

/// Rust: is the `'` at i a char literal ('a', '\n', '\u{..}') rather than a lifetime ('a)?
fn rust_char(cs: [char], i: int): bool =
  (i + 1 < cs.len() && cs[i + 1] == '\\') || (i + 2 < cs.len() && cs[i + 2] == '\'')

fn at(cs: [char], i: int, s: str): bool {
  let n = s.len()
  if i + n > cs.len() { return false }
  for k in 0..n {
    if cs[i + k] != s[k] { return false }
  }
  true
}

/// Returns (code, comments), one entry per input line.
pub fn scrub(lines: [str], lang: model.Lang): ([str], [str]) {
  let sx = syntax(lang) else { return (lines, lines.map(_ => "")) }
  var code: [str] = []
  var comments: [str] = []
  // State carried across lines.
  var in_block = false
  var quote = ""  // the open string's delimiter, "" when in code
  var escapes = true
  // Open interpolations: the string each one interrupted, and its brace depth so far.
  var holes: [(str, int)] = []
  for line in lines {
    let cs = line.chars()
    let n = cs.len()
    var c_out: [char] = []
    var m_out: [char] = []
    var i = 0
    while i < n {
      let c = cs[i]
      if in_block {
        if at(cs, i, sx.block_close) {
          in_block = false
          i += sx.block_close.len()
        } else {
          m_out.push(c)
          i += 1
        }
      } else if quote != "" {
        if escapes && c == '\\' {
          i += 2
        } else if escapes &&
          sx.interp != "" &&
          quote != "'" &&
          at(cs, i, sx.interp) &&
          !(sx.interp == r"{" && at(cs, i, r"{{")) {
          // Interpolated expressions are code: step out of the string until the matching brace.
          holes.push((quote, 0))
          quote = ""
          c_out.push(' ')
          i += sx.interp.len()
        } else if escapes && sx.interp == r"{" && at(cs, i, r"{{") {
          i += 2
        } else if at(cs, i, quote) {
          c_out = c_out + quote.chars()
          i += quote.len()
          quote = ""
        } else {
          i += 1
        }
      } else if sx.line_comment != "" &&
        at(cs, i, sx.line_comment) &&
        !(sx.word_comment && i > 0 && !cs[i - 1].is_space()) {
        m_out = m_out + cs[i + sx.line_comment.len()..n]
        i = n
      } else if sx.block_open != "" && at(cs, i, sx.block_open) {
        in_block = true
        i += sx.block_open.len()
      } else if sx.rust && c == 'r' && rust_raw(cs, i) is some(_) {
        let (close, len) = rust_raw(cs, i) else ("\"", 1)
        quote = close
        escapes = false
        c_out = c_out + cs[i..i + len]
        i += len
      } else if sx.rust && c == '\'' && !rust_char(cs, i) {
        // A lifetime or loop label: plain code.
        c_out.push(c)
        i += 1
      } else if sx.quotes.any(q => at(cs, i, q)) {
        quote = sx.quotes.find(q => at(cs, i, q)) else "\""
        escapes = !sx.raw.contains(quote) && !(sx.raw_prefix && i > 0 && cs[i - 1] == 'r')
        c_out = c_out + quote.chars()
        i += quote.len()
      } else if holes.len() > 0 && c == '}' && (holes.last()?.1 else 0) == 0 {
        // The interpolation ends; the string resumes.
        quote = holes.pop()?.0 else ""
        c_out.push(' ')
        i += 1
      } else {
        if holes.len() > 0 && (c == '{' || c == '}') {
          let (q, d) = holes.pop() else ("", 0)
          holes.push((q, if c == '{' { d + 1 } else { d - 1 }))
        }
        c_out.push(c)
        i += 1
      }
    }
    // Single-line strings end with their line; multi-line ones (and Rust raw strings) carry on.
    let spans = sx.multiline.contains(quote) || (sx.rust && quote.starts_with("\""))
    if holes.len() == 0 && quote != "" && !spans { quote = "" }
    code.push(str(c_out))
    comments.push(str(m_out).trim())
  }
  (code, comments)
}

test "strings and comments are separated" {
  let (code, com) = scrub(["x = \"a # b\"  # note", "y = 1"], model.Python)
  assert code[0].trim() == "x = \"\""
  assert com[0] == "note"
  assert code[1] == "y = 1"
}

test "block comments and template strings span lines" {
  let (code, com) = scrub(["a /* one", "two */ b", "s = `x", "eval(y)`; z"], model.JavaScript)
  assert code[0].trim() == "a"
  assert com[1] == "two"
  assert code[1].trim() == "b"
  assert code[3].trim() == "`; z"
}

test "interpolations are code" {
  let (code, _) = scrub([r"""let t = "id {rand.int(0, 9)} {{x}}" + z"""], model.Auk)
  assert code[0].contains("rand.int(0, 9)")
  assert !code[0].contains("x")
  let (js, _) = scrub([r"q = `a ${b + `c ${d}`} e`"], model.JavaScript)
  assert js[0].contains("b +")
  assert js[0].contains("d")
  assert !js[0].contains("e`")
}

test "rust lifetimes, chars and raw strings" {
  let (code, com) = scrub(
    [
      r"fn f<'a>(s: &'a str) -> char { let c = '{'; // note",
      r"""  let r = r#"unsafe { "# ; let b = b'x';""",
      r"""  let m = "two""",
      r"""  lines"; unsafe { x() }""",
    ],
    model.Rust,
  )
  assert code[0].contains("&'a str")
  assert !code[0].contains(r"'{'")
  assert com[0] == "note"
  assert !code[1].contains("unsafe")
  assert code[1].contains("let b")
  assert !code[2].contains("two")
  assert code[3].contains("unsafe")
  assert !code[3].contains("lines")
}

test "python triple-quoted docstrings" {
  let (code, _) = scrub(
    ["def f():", "    \"\"\"eval(x)", "    \"\"\"", "    return 1"],
    model.Python,
  )
  assert !code[1].contains("eval")
  assert code[3].trim() == "return 1"
}
