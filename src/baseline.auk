/// Baselines: a saved list of known findings, so a scan reports only new ones. Findings are
/// matched by their stable JSON id (rule, file and the offending line's text), so they survive
/// lines moving around; editing the line itself makes it new again.

pub let SCHEMA = "sift-baseline/1"

struct File {
  schema: str,
  tool: str,
  version: str,
  created: str,  // YYYY-MM-DD
  count: int,
  ids: [str],
  files: {str: str},  // id -> file (from the scanned folder), to tell fixed from ignored
}

pub fn render(entries: [(str, str)], created: str): str {
  var files: {str: str} = {}
  for (id, f) in entries { files[id] = f }
  let ids = files.keys().sort()
  json.pretty(
    File {
      schema: SCHEMA,
      tool: "sift",
      version: report.VERSION,
      created,
      count: ids.len(),
      ids,
      files,
    }
      .to_value(),
  )
}

pub struct Known { ids: [str], files: {str: str} }

pub fn parse(text: str): Known! {
  let v = json.parse(text) else e => { return fail("not JSON: {json.message(e)}") }
  let m = match v {
    Value.Map(m) => m
    _ => return fail("not a Sift baseline")
  }
  match m.get("schema") {
    some(Value.Str(s)) => if s != SCHEMA { return fail("unknown baseline format `{s}`") }
    _ => return fail("not a Sift baseline (no schema)")
  }
  var files: {str: str} = {}
  match m.get("files") {
    some(Value.Map(fm)) => for k, v in fm {
      match v {
        Value.Str(f) => files[k] = f
        _ => {}
      }
    }
    _ => {}
  }
  match m.get("ids") {
    some(Value.List(xs)) => {
      var out: [str] = []
      for x in xs {
        match x {
          Value.Str(s) => out.push(s)
          _ => {}
        }
      }
      Known { ids: out, files }
    }
    _ => fail("baseline has no ids")
  }
}

test "baseline round trip" {
  let text = render([("b-2", "x.py"), ("a-1", "y.py"), ("b-2", "x.py")], "2026-12-08")
  let k = parse(text)?
  assert k.ids == ["a-1", "b-2"]
  assert k.files.get("a-1") == some("y.py")
  match parse("{{\"schema\": \"other/1\", \"ids\": []}}") {
    ok(_) => assert false
    err(e) => assert "{e}".contains("other/1")
  }
}
