///|
async fn key_document(
  home : String,
  rotate~ : Bool = false,
  initialize~ : Bool = true,
) -> Json {
  check_output(home)
  if initialize {
    @fs.mkdir(home, permission=0o700, recursive=true, allow_existing=true)
    if owned_mode(c_path(home)) != 0o40700 {
      guard home != "." &&
        home != "/" &&
        home != "/tmp" &&
        home != @env.get_env_var("HOME").unwrap_or("") &&
        owned_mode(c_path(home)) == 0o40755 else {
        fail("INVALID_KEY_DIRECTORY")
      }
      @fs.chmod(home, 0o700)
    }
  }
  guard owned_mode(c_path(home)) == 0o40700 else {
    fail("INVALID_KEY_DIRECTORY")
  }
  let mode = owned_mode(c_path(home + "/master.lock"))
  guard mode == -1 || mode == 0o100600 else { fail("INVALID_KEY_LOCK") }
  let path = home + "/master.key"
  let lock = @fs.open(
    home + "/master.lock",
    mode=ReadWrite,
    create_mode=OpenOrCreate,
    permission=0o600,
  )
  defer lock.close()
  lock.lock(Exclusive)
  if owned_mode(c_path(path)) == -1 {
    guard initialize && !rotate else { fail("INVALID_KEY") }
    let doc : Json = {
      "active_key_id": "k1",
      "keys": { "k1": js(random_id()) },
    }
    let tmp = path + "." + random_id()
    @fs.write_text(
      tmp,
      doc.stringify(),
      permission=0o600,
      create_mode=CreateNew,
      sync=Full,
    )
    errdefer @fs.remove(tmp, allow_missing=true)
    @fs.rename(tmp, path, replace=false)
  }
  guard owned_mode(c_path(path)) == 0o100600 && @fs.file_size(path) <= 8388608L else {
    fail("INVALID_KEY")
  }
  let doc = parse_json(@fs.read_text(path))
  let kid = str(field(doc, "active_key_id"))
  let keys = obj(field(doc, "keys"))
  for name, v in keys {
    guard !name.trim().is_empty() &&
      str(v).length() == 64 &&
      @hex.decode(str(v)).length() == 32 else {
      fail("INVALID_KEY")
    }
  }
  guard keys.contains(kid) else { fail("INVALID_KEY") }
  if rotate {
    let mut index = keys.length() + 1
    while keys.contains("k" + index.to_string()) {
      index += 1
    }
    let name = "k" + index.to_string()
    keys[name] = js(random_id())
    obj(doc)["active_key_id"] = js(name)
    write_output(path, doc.stringify(indent=2))
  }
  doc
}

///|
async fn master_key(home : String) -> (String, Bytes) {
  let doc = key_document(home)
  let kid = str(field(doc, "active_key_id"))
  (kid, @hex.decode(str(field(field(doc, "keys"), kid))))
}

///|
pub async fn rotate_key(home : String) -> String {
  str(field(key_document(home, rotate=true), "active_key_id"))
}

///|
pub async fn key_ids(home : String) -> Array[String] {
  obj(field(key_document(home, initialize=false), "keys")).keys().collect()
}

///|
fn hkdf_expand(prk : Bytes, info : Bytes, length : Int32) -> Bytes {
  let out = Buffer()
  let mut block = b""
  let mut i = 1
  while out.length() < length {
    let buf = Buffer()
    buf.write_bytesview(block)
    buf.write_bytesview(info)
    buf.write_byte(i.to_byte())
    block = @hmac.sum(Sha256, key=prk, buf.to_bytes())
    out.write_bytesview(block[:(length - out.length()).min(32)])
    i += 1
  }
  out.to_bytes()
}

///|
fn derive_bytes(
  kid : String,
  master : Bytes,
  gateway : String,
  user : String,
  sid : String,
  purpose : String,
  length : Int32,
) -> Bytes {
  let parts = [purpose, gateway, user, sid]
  let info = if parts.iter().any(p => p.contains("|")) {
    "actp-hkdf-v2:" + ascii_json(@json.to_json(parts).stringify())
  } else {
    "actp-hkdf-v1|" + parts.join("|")
  }
  let salt = @sha256.sum256(@utf8.encode("actp-salt-v1|" + kid + "|" + gateway))
  let prk = @hmac.sum(Sha256, key=salt, master)
  hkdf_expand(prk, @utf8.encode(info), length)
}

///|
pub async fn derive_secret(
  home : String,
  gateway : String,
  user : String,
  sid : String,
  purpose~ : String = "cas-session",
  key_id? : String,
  length~ : Int32 = 32,
) -> (String, Bytes) {
  guard length > 0 && length <= 8160 else { fail("INVALID_LENGTH") }
  let doc = key_document(home, initialize=key_id is None)
  let kid = key_id.unwrap_or(str(field(doc, "active_key_id")))
  guard field(field(doc, "keys"), kid) is String(raw) else {
    fail("INVALID_KEY")
  }
  (
    kid,
    derive_bytes(kid, @hex.decode(raw), gateway, user, sid, purpose, length),
  )
}

///|
pub async fn sign_record(
  home : String,
  domain : String,
  payload : String,
  key_id? : String,
) -> (String, String) {
  let (kid, key) = derive_secret(
    home,
    "local",
    "system",
    domain,
    purpose="mac-" + domain,
    key_id?,
  )
  (kid, @hex.encode(@hmac.sum(Sha256, key~, @utf8.encode(payload))))
}

///|
pub async fn verify_record(
  home : String,
  domain : String,
  payload : String,
  kid : String,
  signature : String,
) -> Bool {
  if signature.length() != 64 ||
    !signature.to_array().iter().all(c => c.is_ascii_hexdigit()) {
    return false
  }
  let (_, actual) = sign_record(home, domain, payload, key_id=kid) catch {
    _ => return false
  }
  @subtle.constant_time_compare(@utf8.encode(actual), @utf8.encode(signature)) ==
  1
}

///|
pub async fn active_key_id(home : String) -> String {
  str(field(key_document(home), "active_key_id"))
}
