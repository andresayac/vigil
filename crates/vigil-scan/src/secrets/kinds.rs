//! What a password, a key or a token looks like, and how it is masked.

use crate::lenient::rx;

/// The masked form shown for each kind of secret: fixed text, never derived from what was read.
pub(crate) fn mask(kind: &str) -> &'static str {
    match kind {
        "aws_key" => "AKIA…",
        "github_token" => "ghp_…",
        "slack_token" => "xox…",
        "anthropic_key" => "sk-ant-…",
        "openai_key" => "sk-…",
        "azure_key" => "AccountKey=…",
        "bearer_token" => "Bearer …",
        "url_credentials" | "git_credentials" => "https://user:…@",
        "connection_string" => "Password=…",
        "private_key" => "PRIVATE KEY",
        "rdp_password" => "password 51:b:…",
        "gpp_cpassword" => "cpassword=…",
        "unattend_password" => "<Password>…",
        "winlogon_password" => "DefaultPassword",
        "vnc_password" => "VNC password",
        "putty_proxy" => "ProxyPassword",
        "aws_credentials" => "aws_secret_access_key=…",
        "npm_token" => "_authToken=…",
        "pypi_password" => "password=…",
        "docker_credentials" => "auth=…",
        "azure_tokens" => "accessToken",
        "password_list" => "…",
        "password_database" => "KeePass",
        "secret" => "secret=…",
        _ => "password=…",
    }
}

rx!(AWS_KEY, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b");

rx!(
    GITHUB_TOKEN,
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"
);

rx!(SLACK_TOKEN, r"\bxox[baprs]-[A-Za-z0-9-]{10,}");

rx!(ANTHROPIC_KEY, r"\bsk-ant-[A-Za-z0-9_-]{20,}");

rx!(OPENAI_KEY, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}");

rx!(AZURE_KEY, r"(?i)\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{20,}");

rx!(BEARER, r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}");

rx!(URL_CREDS, r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^@\s/]{3,})@");

// `ConvertTo-SecureString "text" -AsPlainText`: a literal, not a variable.
rx!(
    SECURE_STRING,
    r#"(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?:"([^"$]{3,})"|'([^']{3,})')[^|;]*-AsPlainText"#
);

// `net user NAME PASSWORD`: the password is the third word, not a switch or the prompt `*`.
rx!(NET_USER, r"(?i)\bnet(?:\.exe)?\s+user\s+\S+\s+([^\s/*]\S{2,})");

// `/pass:x`, `/password:x`, and `/p:x` without `=` (MSBuild's `/p:Name=Value` is a property).
rx!(
    PASS_SWITCH,
    r#"(?i)(?:^|\s)/(?:pass|password|p):("[^"]{3,}"|[^\s="]{3,})(?:\s|$)"#
);

// `-Password x` with a literal (not `$var`, `(...)`, `@splat` or the next parameter).
rx!(
    PASS_PARAM,
    r#"(?i)(?:^|\s)-(?:password|pass|pwd)\s+("[^"]{3,}"|'[^']{3,}'|[^\s$(@"'-]\S{2,})"#
);

rx!(
    CONN_PASSWORD,
    r#"(?i)(?:server|data source|host|uid|user id|database)\s*=[^;]*;.*?\b(?:password|pwd)\s*=\s*([^;'"\s]{3,})"#
);

rx!(
    GENERIC,
    r#"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret)\b["']?\s*[:=]\s*["']?([^\s"'&;,)]{4,})"#
);

rx!(
    ENV_LINE,
    r#"(?i)^\s*(?:export\s+)?([A-Z0-9_.-]*(?:pass|pwd|secret|token|api_?key|private_?key|access_?key|credential|auth)[A-Z0-9_.-]*)\s*=\s*(.*)$"#
);

rx!(CMDLET, r"^[A-Za-z]+-[A-Za-z]+$");

/// Text that stands for a value rather than being one: variables, templates, masks, examples.
pub(super) fn placeholder(value: &str) -> bool {
    let v = value.trim().trim_matches(|c| c == '"' || c == '\'');
    if v.chars().count() < 3 {
        return true;
    }
    if v.starts_with(['$', '(', '%', '<', '{', '[', '@']) || v.contains("${") || v.contains("{{") {
        return true;
    }
    if v.chars()
        .all(|c| matches!(c, '*' | 'x' | 'X' | '.' | '-' | '_' | '#' | '•'))
    {
        return true;
    }
    if v.eq_ignore_ascii_case("*SENSITIVE*DATA*DELETED*") || CMDLET.is_match(v) {
        return true;
    }
    let lower = v.to_lowercase();
    matches!(
        lower.as_str(),
        "none"
            | "null"
            | "true"
            | "false"
            | "password"
            | "secret"
            | "token"
            | "example"
            | "changeit_example"
            | "your_password"
            | "yourpassword"
            | "your-password"
            | "required"
            | "optional"
            | "string"
            | "undefined"
            | "redacted"
            | "<redacted>"
            | "hidden"
            | "empty"
    ) || lower.starts_with("your_")
        || lower.starts_with("env:")
        || lower.starts_with("process.env")
}

pub(super) fn capture_ok(caps: Option<regex::Captures<'_>>, groups: &[usize]) -> bool {
    caps.is_some_and(|c| {
        groups
            .iter()
            .filter_map(|g| c.get(*g))
            .any(|m| !placeholder(m.as_str()))
    })
}

/// The kinds of secret in one line of text (each kind once).
pub(crate) fn line_kinds(line: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut add = |kind: &'static str| {
        if !out.contains(&kind) {
            out.push(kind);
        }
    };
    if AWS_KEY.is_match(line) {
        add("aws_key");
    }
    if GITHUB_TOKEN.is_match(line) {
        add("github_token");
    }
    if SLACK_TOKEN.is_match(line) {
        add("slack_token");
    }
    if ANTHROPIC_KEY.is_match(line) {
        add("anthropic_key");
    } else if OPENAI_KEY.is_match(line) {
        add("openai_key");
    }
    if AZURE_KEY.is_match(line) {
        add("azure_key");
    }
    if BEARER.is_match(line) {
        add("bearer_token");
    }
    if capture_ok(URL_CREDS.captures(line), &[1]) {
        add("url_credentials");
    }
    if capture_ok(CONN_PASSWORD.captures(line), &[1]) {
        add("connection_string");
    }
    if capture_ok(SECURE_STRING.captures(line), &[1, 2])
        || capture_ok(NET_USER.captures(line), &[1])
        || capture_ok(PASS_SWITCH.captures(line), &[1])
        || capture_ok(PASS_PARAM.captures(line), &[1])
    {
        add("password");
    }
    let connection = capture_ok(CONN_PASSWORD.captures(line), &[1]);
    if let Some(caps) = GENERIC.captures(line)
        && caps.get(2).is_some_and(|m| !placeholder(m.as_str()))
        && !connection
    {
        let key = caps.get(1).map(|m| m.as_str().to_lowercase()).unwrap_or_default();
        add(if key.starts_with("pass") || key == "pwd" {
            "password"
        } else {
            "secret"
        });
    }
    out
}

// `GENERIC` without its leading word boundary, for masking only: `$dbPassword="…"` and
// `GEMINI_API_KEY=…` hide the key word inside a longer name.
rx!(
    GENERIC_ANYWHERE,
    r#"(?i)(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["']?([^\s"'&;,)]{3,})"#
);

/// Replaces the value of every secret this module recognizes with `<redacted>`, keeping the rest
/// of the text. Excerpts that leave the scanner (a PowerShell history command, a profile snippet)
/// go through this, so what `line_kinds` would report as a secret never appears in them.
/// Placeholders (`$var`, `<your-key>`, `****`) are kept: they are not values.
pub(crate) fn mask_values(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    text.split_inclusive('\n').map(mask_line).collect()
}

fn mask_line(line: &str) -> String {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    // Whole tokens: their shape says they are keys.
    for re in [&*AWS_KEY, &*GITHUB_TOKEN, &*SLACK_TOKEN, &*ANTHROPIC_KEY, &*OPENAI_KEY] {
        spans.extend(re.matches(line).iter().map(|m| (m.start(), m.end())));
    }
    // `AccountKey=value`, `Bearer value`: the value after the separator.
    for m in AZURE_KEY.matches(line) {
        if let Some(eq) = m.as_str().find('=') {
            spans.push((m.start() + eq + 1, m.end()));
        }
    }
    for m in BEARER.matches(line) {
        if let Some(space) = m.as_str().find(char::is_whitespace) {
            let rest = &m.as_str()[space..];
            let skip = rest.len() - rest.trim_start().len();
            spans.push((m.start() + space + skip, m.end()));
        }
    }
    // Values in a capture group, unless they are placeholders.
    let groups: [(&crate::lenient::Rx, &[usize]); 8] = [
        (&URL_CREDS, &[1]),
        (&CONN_PASSWORD, &[1]),
        (&SECURE_STRING, &[1, 2]),
        (&NET_USER, &[1]),
        (&PASS_SWITCH, &[1]),
        (&PASS_PARAM, &[1]),
        (&GENERIC_ANYWHERE, &[2]),
        (&ENV_LINE, &[2]),
    ];
    for (re, wanted) in groups {
        for caps in re.captures_all(line) {
            for g in wanted {
                if let Some(m) = caps.get(*g) {
                    let value = m.as_str().trim_end_matches(['\r', '\n']);
                    if !value.trim().is_empty() && !placeholder(value) {
                        spans.push((m.start(), m.start() + value.len()));
                    }
                }
            }
        }
    }
    if spans.is_empty() {
        return line.to_string();
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    for (start, end) in spans {
        if end <= at {
            continue;
        }
        let start = start.max(at);
        out.push_str(&line[at..start]);
        out.push_str("<redacted>");
        at = end;
    }
    out.push_str(&line[at..]);
    out
}
