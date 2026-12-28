///|
fn messages(lang : String) -> Map[String, String] {
  if lang == "id" {
    {
      "desc": "ACTP v{version} - CLI Gateway & eksekusi ACTP-IR",
      "opt_home": "Ubah direktori state ACTP (default: ~/.actp)",
      "opt_no_color": "Matikan warna ANSI pada output terminal",
      "opt_lang": "Bahasa CLI untuk perintah ini (en atau id; override config tersimpan)",
      "cmd_run": "Jalankan satu plan ACTP-IR terhadap tool demo",
      "arg_run_plan": "String plan ACTP-IR",
      "arg_caller": "Identitas principal pemanggil",
      "cmd_stdio": "Baca JSON-lines {plan: ...} dari stdin dan tulis hasil JSON ke stdout",
      "cmd_bind": "Hubungkan server MCP HTTP atau Stdio eksternal",
      "arg_bind_target": "URL endpoint MCP HTTP (kosongkan jika pakai -- <perintah stdio>)",
      "arg_bind_name": "Nama namespace untuk server MCP yang dihubungkan",
      "cmd_unbind": "Lepas namespace server MCP",
      "arg_unbind_name": "Namespace yang akan dilepas",
      "cmd_list": "Tampilkan sumber MCP terhubung dan daftar tool",
      "arg_list_ns": "Filter tool berdasarkan namespace",
      "cmd_sync": "Sinkronkan ulang tool MCP upstream dan naikkan revisi registry",
      "arg_sync_name": "Sinkronkan namespace tertentu (default: semua)",
      "cmd_serve": "Jalankan ACTP Gateway (Streamable HTTP, UDS, atau Stdio MCP)",
      "arg_serve_host": "Host bind (default dari policies.toml: 127.0.0.1)",
      "arg_serve_port": "Port bind (default dari policies.toml: 1400)",
      "arg_serve_uds": "Bind ke path Unix Domain Socket sebagai pengganti TCP",
      "arg_serve_stdio": "Jalankan Dual-Era MCP lewat stdin/stdout",
      "arg_serve_mode": "Mode untuk server --stdio",
      "arg_serve_principal": "ID principal untuk server --stdio",
      "cmd_tokens": "Kelola token Bearer Gateway per-harness",
      "cmd_tok_create": "Buat token Bearer baru per-harness",
      "arg_tok_harness": "Nama harness (mis. hermes, claude, codex)",
      "arg_tok_principal": "ID principal yang terikat ke token ini",
      "arg_tok_scopes": "Scope yang diizinkan",
      "cmd_tok_list": "Tampilkan daftar token (metadata saja)",
      "cmd_tok_revoke": "Cabut token berdasarkan ID",
      "arg_tok_id": "ID token (tok_...)",
      "cmd_approvals": "Periksa antrean persetujuan Gateway",
      "cmd_aprs_list": "Tampilkan daftar persetujuan",
      "arg_aprs_status": "Filter status (PENDING, APPROVED, CONSUMED, UNKNOWN, ...)",
      "cmd_approve": "Setujui aksi HIGH_SINK yang tertunda",
      "arg_approval_id": "ID persetujuan (apr_...)",
      "cmd_reject": "Tolak aksi HIGH_SINK yang tertunda",
      "cmd_sf": "Buat file ACTP.md dan SKILL.md per-namespace secara aman",
      "cmd_sf_gen": "Buat/perbarui SKILL.md per-namespace dengan diff & konfirmasi",
      "arg_sf_ns": "Namespace tertentu (default: semua)",
      "arg_sf_out": "Direktori target skills",
      "arg_sf_yes": "Setujui penulisan/pembaruan file SKILL.md",
      "cmd_sf_boot": "Cetak atau tulis ACTP.md universal",
      "arg_sf_boot_out": "Tulis ACTP.md ke path (default: stdout)",
      "cmd_install": "Buat/pasang config MCP dengan token Bearer khusus untuk harness",
      "arg_install_client": "Harness AI target",
      "arg_install_mode": "Mode endpoint Gateway",
      "arg_install_url": "Base URL Gateway",
      "arg_install_principal": "ID principal kustom",
      "arg_install_out": "Path file output kustom",
      "arg_install_apply": "Tulis file config ke disk (default: preview saja)",
      "cmd_doctor": "Periksa izin file, penyimpanan, dan kesehatan ACTP Gateway",
      "arg_doctor_init": "Inisialisasi state gateway sebelum pemeriksaan",
      "cmd_lang": "Lihat atau atur bahasa CLI secara permanen (en atau id)",
      "arg_lang_action": "Aksi (get, set) atau kode bahasa langsung (en, id)",
      "arg_lang_value": "Kode bahasa saat memakai 'set' (en atau id)",
      "err_label": "Error:",
      "err_bind_target": "Berikan URL http(s):// atau `-- <perintah stdio>`.",
      "err_invalid_lang": "Bahasa '{value}' tidak didukung. Gunakan 'en' atau 'id'.",
      "msg_lang_saved": "Bahasa CLI diset permanen ke 'id' (Bahasa Indonesia).",
      "msg_gateway_listening": "{tag} Aktif di {addr} (/mcp, /mcp/compat)\n",
    }
  } else {
    {
      "desc": "ACTP v{version} - Universal Agent Execution Layer & Gateway CLI",
      "opt_home": "Override ACTP state directory (default: ~/.actp)",
      "opt_no_color": "Disable ANSI colors in terminal output",
      "opt_lang": "CLI language for this command (en or id; overrides saved config)",
      "cmd_run": "Execute a single ACTP-IR plan against demo tools",
      "arg_run_plan": "ACTP-IR plan string",
      "arg_caller": "Caller principal identity",
      "cmd_stdio": "Read JSON-lines {plan: ...} from stdin and write JSON results to stdout",
      "cmd_bind": "Bind an external HTTP or Stdio MCP server",
      "arg_bind_target": "HTTP MCP endpoint URL (omit when using -- <stdio cmd>)",
      "arg_bind_name": "Namespace name for the bound MCP server",
      "cmd_unbind": "Unbind an MCP server namespace",
      "arg_unbind_name": "Namespace to unbind",
      "cmd_list": "List bound MCP sources and registered tools",
      "arg_list_ns": "Filter tools by namespace",
      "cmd_sync": "Re-discover upstream MCP tools and bump registry revision",
      "arg_sync_name": "Sync a specific namespace (default: all)",
      "cmd_serve": "Run ACTP Gateway (Streamable HTTP, UDS, or Stdio MCP)",
      "arg_serve_host": "Bind host (default from policies.toml: 127.0.0.1)",
      "arg_serve_port": "Bind port (default from policies.toml: 1400)",
      "arg_serve_uds": "Bind to a Unix Domain Socket path instead of TCP",
      "arg_serve_stdio": "Serve Dual-Era MCP over stdin/stdout",
      "arg_serve_mode": "Mode for --stdio server",
      "arg_serve_principal": "Principal ID for --stdio server",
      "cmd_tokens": "Manage per-harness Gateway Bearer tokens",
      "cmd_tok_create": "Mint a new per-harness Bearer token",
      "arg_tok_harness": "Harness name (e.g. hermes, claude, codex)",
      "arg_tok_principal": "Principal ID mapped to this token",
      "arg_tok_scopes": "Allowed scopes",
      "cmd_tok_list": "List tokens (metadata only)",
      "cmd_tok_revoke": "Revoke a token by ID",
      "arg_tok_id": "Token ID (tok_...)",
      "cmd_approvals": "Inspect Gateway approval queue",
      "cmd_aprs_list": "List approvals",
      "arg_aprs_status": "Filter by status (PENDING, APPROVED, CONSUMED, UNKNOWN, ...)",
      "cmd_approve": "Approve a pending HIGH_SINK action",
      "arg_approval_id": "Approval ID (apr_...)",
      "cmd_reject": "Reject a pending HIGH_SINK action",
      "cmd_sf": "Generate ACTP.md and per-namespace SKILL.md files safely",
      "cmd_sf_gen": "Generate/update per-namespace SKILL.md with diff & approval gate",
      "arg_sf_ns": "Specific namespace (default: all)",
      "arg_sf_out": "Target skills directory",
      "arg_sf_yes": "Approve writing/updating SKILL.md files",
      "cmd_sf_boot": "Print or write universal ACTP.md",
      "arg_sf_boot_out": "Write ACTP.md to path (default: stdout)",
      "cmd_install": "Generate/install MCP config with dedicated Bearer token for a harness",
      "arg_install_client": "Target AI harness",
      "arg_install_mode": "Gateway endpoint mode",
      "arg_install_url": "Gateway base URL",
      "arg_install_principal": "Custom principal ID",
      "arg_install_out": "Custom output file path",
      "arg_install_apply": "Write config file to disk (default: preview only)",
      "cmd_doctor": "Inspect ACTP Gateway permissions and storage",
      "arg_doctor_init": "Initialize gateway state before checking",
      "cmd_lang": "Show or permanently set CLI language (en or id)",
      "arg_lang_action": "Action (get, set) or language code directly (en, id)",
      "arg_lang_value": "Language code when using 'set' (en or id)",
      "err_label": "Error:",
      "err_bind_target": "Provide an http(s):// URL or `-- <stdio command>`.",
      "err_invalid_lang": "Unsupported language '{value}'. Use 'en' or 'id'.",
      "msg_lang_saved": "CLI language permanently set to 'en' (English).",
      "msg_gateway_listening": "{tag} Listening on {addr} (/mcp, /mcp/compat)\n",
    }
  }
}

///|
async fn language(home : String, f : Map[String, String]) -> (String, String) {
  for
    (value, source) in [
      (f.get("--lang"), "cli_flag"),
      (@env.get_env_var("ACTP_LANG"), "env"),
    ] {
    if value is Some(s) {
      let lang = s.trim().to_owned().to_lower()
      if ["en", "id"].contains(lang) {
        return (lang, source)
      }
    }
  }
  let cfg = read_state(home, "cli_config") catch { _ => Json::empty_object() }
  let lang = text(cfg, "language")
  if lang == "id" || lang == "en" {
    (lang, "config")
  } else {
    ("en", "default")
  }
}

///|
fn help(lang : String) -> String {
  let m = messages(lang)
  let result = [
    m["desc"].replace(old="{version}", new="0.1.0"),
    "actp [--home DIR] [--lang en|id] <command>",
    "",
  ]
  for
    cmd in [
      "run", "stdio", "bind", "unbind", "list", "sync", "serve", "tokens", "approvals",
      "approve", "reject", "sf", "install", "doctor", "lang",
    ] {
    let name = if cmd == "sf" { "skillforge" } else { cmd }
    result.push(name + "    " + m["cmd_" + cmd])
  }
  result.push(
    if lang == "id" {
      "bench    Uji kinerja broker lokal"
    } else {
      "bench    Benchmark the local broker"
    },
  )
  result.join("\n")
}
