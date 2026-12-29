///|
fn schema_nodes(root : Json) -> Map[String, Json] raise {
  validate_tree(root, 0)
  let nodes : Map[String, Json] = Map([])
  let refs = []
  let uri = text(root, "$schema").trim_end(chars="#").to_owned()
  let draft = match uri {
    "http://json-schema.org/draft-07/schema"
    | "https://json-schema.org/draft-07/schema" => 7
    "https://json-schema.org/draft/2019-09/schema" => 2019
    "https://json-schema.org/draft/2020-12/schema" | "" => 2020
    _ => fail("SCHEMA_VIOLATION")
  }
  fn strings(v : Json) -> Unit raise {
    let seen = Map([])
    for value in arr(v) {
      let s = str(value)
      guard !seen.contains(s) else { fail("SCHEMA_VIOLATION") }
      seen[s] = true
    }
  }
  fn visit(v : Json, path : String, depth : Int32) -> Unit raise {
    guard depth <= 32 && nodes.length() < 4096 else { fail("SCHEMA_VIOLATION") }
    nodes[path] = v
    if v is True || v is False {
      return
    }
    for key, x in obj(v) {
      let prefix = path + "/" + key
      if (
          draft == 7 &&
          [
            "minContains", "maxContains", "dependentRequired", "dependentSchemas",
          ].contains(key)
        ) ||
        (draft != 2020 && key == "prefixItems") ||
        (
          draft == 2020 &&
          (
            key == "additionalItems" ||
            key == "dependencies" ||
            (key == "items" && x is Array(_))
          )
        ) {
        fail("SCHEMA_VIOLATION")
      }
      match key {
        "$schema" => {
          guard depth == 0 &&
            x is String(s) &&
            uri != "" &&
            (s == uri || s == uri + "#") else {
            fail("SCHEMA_VIOLATION")
          }
        }
        "$id" => {
          guard depth == 0 && x is String(s) && !s.contains("#") else {
            fail("SCHEMA_VIOLATION")
          }
        }
        "$ref" => {
          let pointer = str(x)
          guard !pointer.contains("%") else { fail("SCHEMA_VIOLATION") }
          refs.push(pointer)
        }
        "properties"
        | "$defs"
        | "definitions"
        | "patternProperties"
        | "dependentSchemas"
        | "dependencies"
        | "dependentRequired" =>
          for name, child in obj(x) {
            if key == "patternProperties" {
              ignore(regex(name, ""))
            }
            if key == "dependentRequired" ||
              (key == "dependencies" && child is Array(_)) {
              strings(child)
              continue
            }
            let escaped = name
              .replace_all(old="~", new="~0")
              .replace_all(old="/", new="~1")
            visit(child, prefix + "/" + escaped, depth + 1)
          }
        "anyOf" | "oneOf" | "allOf" | "prefixItems" | "items" if x is Array(a) => {
          guard !a.is_empty() else { fail("SCHEMA_VIOLATION") }
          for i, child in a {
            visit(child, prefix + "/" + i.to_string(), depth + 1)
          }
        }
        "items"
        | "additionalProperties"
        | "additionalItems"
        | "not"
        | "if"
        | "then"
        | "else"
        | "contains"
        | "propertyNames" => visit(x, prefix, depth + 1)
        "type" => {
          let types = if x is Array(a) {
            strings(x)
            a
          } else {
            [x]
          }
          guard !types.is_empty() &&
            types
            .iter()
            .all(t => {
              t is String(s) &&
              [
                "number", "integer", "boolean", "string", "array", "object", "null",
              ].contains(s)
            }) else {
            fail("SCHEMA_VIOLATION")
          }
        }
        "required" => strings(x)
        "enum" => {
          guard x is Array(a) && !a.is_empty() else { fail("SCHEMA_VIOLATION") }
        }
        "minimum"
        | "maximum"
        | "exclusiveMinimum"
        | "exclusiveMaximum"
        | "multipleOf" => {
          guard x is Number(n, ..) &&
            valid_number(x) &&
            (key != "multipleOf" || n > 0) else {
            fail("SCHEMA_VIOLATION")
          }
        }
        "minLength"
        | "maxLength"
        | "minItems"
        | "maxItems"
        | "minProperties"
        | "maxProperties"
        | "minContains"
        | "maxContains" => {
          guard integer(x) >= 0 else { fail("SCHEMA_VIOLATION") }
        }
        "uniqueItems" => {
          guard x is True || x is False else { fail("SCHEMA_VIOLATION") }
        }
        "pattern" => ignore(regex(str(x), ""))
        "const"
        | "description"
        | "title"
        | "default"
        | "examples"
        | "format"
        | "$comment"
        | "readOnly"
        | "writeOnly"
        | "deprecated" => ()
        "unevaluatedProperties"
        | "unevaluatedItems"
        | "$dynamicRef"
        | "$recursiveRef"
        | "$dynamicAnchor"
        | "$recursiveAnchor"
        | "$anchor"
        | "id"
        | "$vocabulary" => fail("UNSUPPORTED_SCHEMA")
        "allOf" | "anyOf" | "oneOf" | "prefixItems" => fail("SCHEMA_VIOLATION")
        _ => ()
      }
    }
  }
  let kinds = obj(root).get("type").unwrap_or(js("object"))
  guard (draft == 7 && obj(root).contains("$ref")) ||
    kinds == js("object") ||
    (kinds is Array(a) && a.contains(js("object"))) else {
    fail("SCHEMA_VIOLATION")
  }
  visit(root, "#", 0)
  for path in refs {
    guard nodes.contains(path) else { fail("SCHEMA_VIOLATION") }
  }
  nodes
}
