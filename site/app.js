"use strict";

(function () {
  var REPO_BLOB = "https://github.com/dewangannitin858-create/Optimus-Prime/blob/main/";

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  // Mobile nav toggle
  var navToggle = document.getElementById("nav-toggle");
  var siteNav = document.getElementById("site-nav");
  if (navToggle && siteNav) {
    navToggle.addEventListener("click", function () {
      var open = siteNav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    siteNav.addEventListener("click", function (ev) {
      if (ev.target && ev.target.tagName === "A") {
        siteNav.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Scroll reveal animations respecting prefers-reduced-motion
  var revealNodes = document.querySelectorAll(".reveal");
  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduceMotion || typeof IntersectionObserver === "undefined") {
    revealNodes.forEach(function (node) {
      node.classList.add("is-visible");
    });
  } else {
    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.1 }
    );
    revealNodes.forEach(function (node) {
      observer.observe(node);
    });
  }

  // Benchmark Matrix (exact counts collected from tests/)
  var BENCHMARKS = [
    {
      cat: "policy",
      title: "Deep Defensive & AI-Safety Audit",
      scope: "Host/JSON/route boundaries, Ollama and graph safety, redaction, TOML/link/path checks, container/report/anomaly and site consistency",
      source: "tests/test_deep_defensive_audit.py",
      cases: 75
    },
    {
      cat: "http",
      title: "HTTP/1.1 Framing & Methods (Round 8)",
      scope: "Missing/duplicate/invalid Host, CL.TE, TE, bare CR/LF, bad header name, disallowed method, baselines",
      source: "tests/test_defensive_validation.py",
      cases: 13
    },
    {
      cat: "http",
      title: "Auth, Multiplicity & Query Boundaries (Round 8)",
      scope: "Bearer boundary inputs, duplicate Authorization headers, exact /v1/status route without query bypass",
      source: "tests/test_defensive_validation.py",
      cases: 9
    },
    {
      cat: "http",
      title: "JSON Body & Content-Type Boundaries (Round 8)",
      scope: "Oversized (4097 B), deep nesting, duplicate keys, invalid UTF-8, NaN/Infinity, media-type enforcement",
      source: "tests/test_defensive_validation.py",
      cases: 8
    },
    {
      cat: "http",
      title: "Server Core & HTTP/0.9 CRLF Regression",
      scope: "Bearer token checks, input validation, rate limiting, R3-01 HTTP/0.9 CRLF status/headers",
      source: "tests/test_server.py",
      cases: 3
    },
    {
      cat: "policy",
      title: "TOML Policy-as-Code Validation (Round 8)",
      scope: "bool-as-int, float, zero/negative/ceiling, queue < concurrent, loopback_only=false, unknown keys, symlinks",
      source: "tests/test_defensive_validation.py",
      cases: 12
    },
    {
      cat: "policy",
      title: "Manifest & Report Path Normalization (Round 8)",
      scope: "Traversal, encoded separators, trailing dot/space, Windows reserved names, drive-root & symlink guards",
      source: "tests/test_defensive_validation.py",
      cases: 15
    },
    {
      cat: "policy",
      title: "Static Container / DB-Init Audit Suite",
      scope: "Repo audit, dangerous capabilities, quoted root, SQL password redaction, wildcard Postgres bind, path/size caps, CLI JSON",
      source: "tests/test_container_audit.py",
      cases: 10
    },
    {
      cat: "policy",
      title: "Container & Shell-Expansion Controls (Round 8)",
      scope: "Multi-file synthetic policy violations + safe ${VAR:-} placeholder negative control",
      source: "tests/test_defensive_validation.py",
      cases: 2
    },
    {
      cat: "policy",
      title: "Report Escaping & Anomaly JSONL (Round 8)",
      scope: "HTML/Unicode/ANSI escaping, CSP preservation, traversal/symlink asset checks, malformed JSONL records",
      source: "tests/test_defensive_validation.py",
      cases: 8
    },
    {
      cat: "policy",
      title: "Supply-Chain Manifest & Drift Detection",
      scope: "Deterministic SHA-256 manifest, modified/missing/swapped detection, .env/private exclusion, --sbom CLI",
      source: "tests/test_supply_chain.py",
      cases: 7
    },
    {
      cat: "policy",
      title: "CLI, Skillogy, Graph, LiteLLM, Doctor, Lab & Hygiene",
      scope: "CLI (16), playbooks/inert stubs (9), dry-run graph (5), OllamaRouter (3), hygiene (2), doctor (1), lab (1)",
      source: "tests/test_cli.py",
      cases: 37
    },
    {
      cat: "redaction",
      title: "Deception & Snippet Redaction (Round 8)",
      scope: "Synthetic Bearer/Cookie/query/Windows-path markers + 90k-char linear-time repeatability guard",
      source: "tests/test_defensive_validation.py",
      cases: 2
    },
    {
      cat: "redaction",
      title: "Decoy Responder & Tarpit Logger Unit Checks",
      scope: "Label sanitization, PEM/credential/query/Bearer/ANSI redaction, structured event emission without sockets",
      source: "tests/test_deception.py",
      cases: 3
    },
    {
      cat: "arena",
      title: "Round 1 Adversarial Red-Team Suite",
      scope: "YAML bombs, path tricks, SSRF, auth entropy, rate limiting, audit chain, sandbox, CI checks",
      source: "tests/test_adversarial_redteam.py",
      cases: 44
    },
    {
      cat: "arena",
      title: "Round 2 Attacks — Part 1 (ATK-001–ATK-050)",
      scope: "YAML/path/host/TLS/firewall, dry-run prompt injection, graph depth, Ollama SSRF & redirect blocks",
      source: "tests/test_round2_attacks_part1.py",
      cases: 50
    },
    {
      cat: "arena",
      title: "Round 2 Attacks — Part 2 (ATK-051–ATK-100)",
      scope: "Auth/rate-limit/HTTP, log injection/redaction, audit hash chain/checkpoints, sandbox & CI SHA pinning",
      source: "tests/test_round2_attacks_part2.py",
      cases: 50
    },
    {
      cat: "arena",
      title: "Round 4 Loopback Cyber Arena (ARENA-001–035)",
      scope: "Slowloris, CL.TE smuggling, truncated body, negative Content-Length, burst flood, deception, SBOM, checkpoint",
      source: "tests/test_cyber_arena.py",
      cases: 41
    },
    {
      cat: "arena",
      title: "Round 5 Concurrency, Redaction & Anomaly Suite",
      scope: "503 connection cap, zero slot leak, JWT/cookie/prefix/UNC/Linux redaction, ReDoS guard, --analyze-events",
      source: "tests/test_cyber_arena_round5.py",
      cases: 9
    },
    {
      cat: "arena",
      title: "Round 7 Policy, Protocol & Report Suite (R7-001–013)",
      scope: "TOML tamper, duplicate Host, mixed-case headers, script hygiene, strict CSP, --export-report XSS checks",
      source: "tests/test_cyber_arena_round7.py",
      cases: 21
    },
    {
      cat: "policy",
      title: "Showcase Site & Open Challenge Smoke Checks",
      scope: "CSP/meta and same-origin telemetry checks, HUD privacy/rule mapping/tab-switch behavior, simulator regression guards, Vercel headers and challenge assets",
      source: "tests/test_site_and_challenge.py",
      cases: 14
    }
  ];

  var benchmarkBody = document.getElementById("benchmark-tbody");
  function renderBenchmarks(filter) {
    if (!benchmarkBody) {
      return;
    }
    clearEl(benchmarkBody);
    var total = 0;
    BENCHMARKS.forEach(function (row) {
      if (filter !== "all" && row.cat !== filter) {
        return;
      }
      total += row.cases;
      var tr = document.createElement("tr");
      tr.appendChild(makeEl("td", "", row.title));
      tr.appendChild(makeEl("td", "muted", row.scope));
      var srcTd = document.createElement("td");
      var srcLink = makeEl("a", "mono small", row.source);
      srcLink.setAttribute("href", REPO_BLOB + row.source);
      srcLink.setAttribute("target", "_blank");
      srcLink.setAttribute("rel", "noopener noreferrer");
      srcTd.appendChild(srcLink);
      tr.appendChild(srcTd);
      tr.appendChild(makeEl("td", "num-col", String(row.cases)));
      benchmarkBody.appendChild(tr);
    });
    var sumTr = document.createElement("tr");
    var labelTd = makeEl("td", "", filter === "all" ? "Total verified test cases" : "Filtered subtotal");
    labelTd.colSpan = 3;
    sumTr.appendChild(labelTd);
    sumTr.appendChild(makeEl("td", "num-col", String(total)));
    benchmarkBody.appendChild(sumTr);
  }
  renderBenchmarks("all");

  document.querySelectorAll(".filter-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll(".filter-btn").forEach(function (other) {
        other.classList.remove("active");
        other.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      renderBenchmarks(btn.getAttribute("data-filter") || "all");
    });
  });

  // Testing Arena (100% client-side rule simulator mirroring repo logic)
  var HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
  var REG_NAME_RE = /^(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+$/;

  function validHostHeader(value) {
    if (!value || value !== value.trim()) {
      return false;
    }
    if (value.charAt(value.length - 1) === ".") {
      return false;
    }
    for (var i = 0; i < value.length; i += 1) {
      var code = value.charCodeAt(i);
      if (code <= 32 || code === 127) {
        return false;
      }
    }
    if (value.charAt(0) === "[") {
      var close = value.indexOf("]");
      if (close < 0) {
        return false;
      }
      var ipPart = value.slice(1, close);
      if (!/^[0-9A-Fa-f:.]+$/.test(ipPart) || ipPart.indexOf(":") < 0) {
        return false;
      }
      var rest = value.slice(close + 1);
      if (!rest) {
        return true;
      }
      if (rest.charAt(0) !== ":") {
        return false;
      }
      var v6Port = rest.slice(1);
      return /^[0-9]+$/.test(v6Port) && Number(v6Port) > 0 && Number(v6Port) <= 65535;
    }
    var parts = value.split(":");
    if (parts.length > 2) {
      return false;
    }
    if (!REG_NAME_RE.test(parts[0])) {
      return false;
    }
    if (parts.length === 2) {
      return /^[0-9]+$/.test(parts[1]) && Number(parts[1]) > 0 && Number(parts[1]) <= 65535;
    }
    return true;
  }

  function decodeEscapes(raw) {
    return raw.replace(/\\r\\n/g, "\r\n").replace(/\\r/g, "\r").replace(/\\n/g, "\n");
  }

  function evaluateHttp(raw, emitTelemetry) {
    var text = decodeEscapes(raw);
    if (!text.trim()) {
      return { verdict: "READY", tone: "idle", summary: "Paste a raw HTTP/1.1 request to inspect.", findings: [], preview: "" };
    }
    var findings = [];
    var sepIdx = text.indexOf("\r\n\r\n");
    var headPart = sepIdx >= 0 ? text.slice(0, sepIdx) : text;
    var bodyPart = sepIdx >= 0 ? text.slice(sepIdx + 4) : "";

    var rawLines = headPart.split(/\r\n/);
    if (sepIdx < 0 && text.indexOf("\n\n") >= 0) {
      rawLines = text.slice(0, text.indexOf("\n\n")).split(/\r\n/);
      bodyPart = text.slice(text.indexOf("\n\n") + 2);
    }

    var reqLine = rawLines[0] || "";
    if (/\r|\n/.test(reqLine)) {
      findings.push({ rule: "HTTP-CRLF-001", status: "400", detail: "Bare CR or LF detected in request line (RFC 9112 violation; rejected by RequestHandler.parse_request)." });
    }
    var tokens = reqLine.replace(/\r|\n/g, "").split(" ");
    var method = tokens[0] || "";
    var target = tokens[1] || "";
    var version = tokens[2] || "";

    if (tokens.length !== 3 || !/^HTTP\/[0-9]\.[0-9]$/.test(version)) {
      findings.push({ rule: "HTTP-VER-001", status: "400", detail: "Malformed request line or unsupported HTTP version." });
    }
    if (method && method !== "POST") {
      findings.push({ rule: "HTTP-METHOD-405", status: "405", detail: "Method '" + method + "' is disallowed; only POST /v1/status is implemented." });
    }
    if (target.indexOf("\x00") >= 0) {
      findings.push({ rule: "HTTP-NULL-400", status: "400", detail: "Null byte in request target." });
    } else if (target && target !== "/v1/status") {
      findings.push({ rule: "HTTP-ROUTE-404", status: "404", detail: "Target '" + target + "' does not match exact route '/v1/status' (query strings/absolute targets rejected)." });
    }

    var hosts = [];
    var auths = [];
    var ctypes = [];
    var clengths = [];
    var hasTe = false;

    for (var i = 1; i < rawLines.length; i += 1) {
      var line = rawLines[i];
      if (!line) {
        continue;
      }
      if (/\r|\n/.test(line)) {
        findings.push({ rule: "HTTP-CRLF-002", status: "400", detail: "Bare CR or LF detected in a header line." });
      }
      var clean = line.replace(/[\r\n]/g, "");
      var colon = clean.indexOf(":");
      if (colon <= 0) {
        findings.push({ rule: "HTTP-HDR-400", status: "400", detail: "Header line missing colon separator." });
        continue;
      }
      var name = clean.slice(0, colon);
      var val = clean.slice(colon + 1).replace(/^[ \t]*/, "");
      if (!HEADER_NAME_RE.test(name)) {
        findings.push({ rule: "HTTP-HDR-NAME", status: "400", detail: "Invalid header field name '" + name + "' (whitespace or non-token char)." });
      }
      var lower = name.toLowerCase();
      if (lower === "host") {
        hosts.push(val);
      } else if (lower === "authorization") {
        auths.push(val);
      } else if (lower === "content-type") {
        ctypes.push(val);
      } else if (lower === "content-length") {
        clengths.push(val);
      } else if (lower === "transfer-encoding") {
        hasTe = true;
      }
    }

    if (version === "HTTP/1.1" && hosts.length !== 1) {
      findings.push({ rule: "HTTP-HOST-001", status: "400", detail: "HTTP/1.1 requires exactly one Host header (found " + hosts.length + "; R7-005)." });
    } else if (hosts.length > 1) {
      findings.push({ rule: "HTTP-HOST-001", status: "400", detail: "Duplicate Host headers rejected (R7-005)." });
    } else if (hosts.length === 1 && !validHostHeader(hosts[0])) {
      findings.push({ rule: "HTTP-HOST-002", status: "400", detail: "Invalid Host header syntax." });
    }

    if (hasTe) {
      findings.push({ rule: "HTTP-TE-001", status: "400", detail: "Transfer-Encoding header rejected unconditionally to block CL.TE / TE.CL smuggling (ARENA-007)." });
    }
    if (auths.length !== 1) {
      findings.push({ rule: "HTTP-AUTH-401", status: "401", detail: "Expected exactly one Authorization header (found " + auths.length + ")." });
    } else if (!/^Bearer \S+$/.test(auths[0])) {
      findings.push({ rule: "HTTP-AUTH-401", status: "401", detail: "Authorization header must use single 'Bearer <token>' scheme." });
    }
    if (ctypes.length > 1 || (ctypes.length === 1 && ctypes[0].split(";", 1)[0].trim().toLowerCase() !== "application/json")) {
      findings.push({ rule: "HTTP-CT-415", status: "415", detail: "Unsupported or duplicate Content-Type; only single application/json is accepted." });
    }
    if (clengths.length !== 1) {
      findings.push({ rule: "HTTP-CL-400", status: "400", detail: "Expected exactly one Content-Length header (found " + clengths.length + ")." });
    } else if (!/^-?[0-9]+$/.test(clengths[0]) || Number(clengths[0]) < 0) {
      findings.push({ rule: "HTTP-CL-400", status: "400", detail: "Content-Length must be a non-negative integer (ARENA-019)." });
    } else {
      var declared = Number(clengths[0]);
      if (declared > 4096) {
        findings.push({ rule: "HTTP-BODY-413", status: "413", detail: "Declared Content-Length exceeds MAX_BODY_BYTES (4096)." });
      } else if (sepIdx >= 0 && bodyPart.length < declared) {
        findings.push({ rule: "HTTP-BODY-400", status: "400", detail: "Incomplete body: received " + bodyPart.length + " bytes, expected " + declared + " (ARENA-003)." });
      }
    }

    if (findings.length === 0) {
      return {
        verdict: "ALLOWED",
        tone: "clean",
        summary: "Passes mirrored HTTP/1.1 framing, Host, Authorization format, Content-Type, and Content-Length checks (token entropy/value still checked server-side).",
        findings: [{ rule: "HTTP-OK", status: "200", detail: "Request would proceed to constant-time Bearer verification and JSON body validation on POST /v1/status." }],
        preview: ""
      };
    }
    return {
      verdict: "BLOCKED",
      tone: "blocked",
      summary: "Rejected by " + findings.length + " mirrored server rule(s) with Connection: close and mandatory security headers.",
      findings: findings,
      preview: ""
    };
  }

  function evaluateRedaction(raw, emitTelemetry) {
    if (!raw) {
      return { verdict: "READY", tone: "idle", summary: "Paste synthetic log text containing benign fake markers to test redaction.", findings: [], preview: "" };
    }
    var rules = [
      { id: "REDACT-COOKIE", re: /\b(set-cookie|cookie)\s*:\s*[^ \t\r\n]+/gi, rep: "$1: <redacted>", label: "Cookie / Set-Cookie header value" },
      { id: "REDACT-QUERY", re: /([?&](?:token|access_token|refresh_token|id_token|oauth[_-]?(?:token|signature)|client[_-]?secret|api[_-]?key|apikey|key|secret[_-]?key|secret|password|sig)=)[^&\s#]+/gi, rep: "$1<redacted>", label: "Sensitive URL query parameter" },
      { id: "REDACT-ASSIGN", re: /(?<![A-Za-z0-9_])(["']?[A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|pwd)[A-Za-z0-9_]*["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;]+)/gi, rep: "$1<redacted>", label: "Key/value credential assignment" },
      { id: "REDACT-BEARER", re: /\bbearer\s+(?:"[^"\r\n]*"|'[^'\r\n]*'|[A-Za-z0-9._~+/=-]+)/gi, rep: "Bearer <redacted>", label: "Bearer authorization token" },
      { id: "REDACT-BASIC", re: /\bbasic\s+[A-Za-z0-9._~+/=-]+/gi, rep: "Basic <redacted>", label: "Basic authorization value" },
      { id: "REDACT-JWT", re: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g, rep: "<jwt>", label: "JWT-shaped 3-part token" },
      { id: "REDACT-PREFIX", re: /\b(?:ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16})\b/g, rep: "<redacted>", label: "Known credential prefix" },
      { id: "REDACT-UNC", re: /\\\\[^\s\\]+\\[^\s]+/g, rep: "<path>", label: "UNC network share path" },
      { id: "REDACT-WINPATH", re: /(?<![A-Za-z0-9])[A-Z]:[\\/](?:[^\\/\s]+[\\/])*[^\\/\s]+/gi, rep: "<path>", label: "Windows local file path" },
      { id: "REDACT-LINUXPATH", re: /(?<![\w/])\/(?:etc|home|root)(?:\/[^\s;,)'"]*)?/g, rep: "<path>", label: "Sensitive Linux system/user path" }
    ];
    var decoded = raw.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, function (match, unicode, hex) {
      return String.fromCharCode(parseInt(unicode || hex, 16));
    });
    var hasControl = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(decoded);
    var ansiStripped = decoded.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "");
    var pemBegin = /-----BEGIN [^\r\n]*?PRIVATE KEY-----/gi;
    var pemEnd = /-----END [^\r\n]*?PRIVATE KEY-----/gi;
    var pemParts = [];
    var pemCursor = 0;
    var pemMatch;
    while ((pemMatch = pemBegin.exec(ansiStripped)) !== null) {
      pemParts.push(ansiStripped.slice(pemCursor, pemMatch.index), "<pem>");
      pemEnd.lastIndex = pemBegin.lastIndex;
      var endMatch = pemEnd.exec(ansiStripped);
      if (!endMatch) {
        pemCursor = ansiStripped.length;
        pemBegin.lastIndex = ansiStripped.length;
        break;
      }
      pemCursor = pemEnd.lastIndex;
      pemBegin.lastIndex = pemCursor;
    }
    pemParts.push(ansiStripped.slice(pemCursor));
    var pemMasked = pemParts.join("");
    var findings = [];
    if (pemMasked !== ansiStripped) {
      findings.push({ rule: "REDACT-PEM", status: "REDACTED", detail: "PEM private-key block masked." });
    }
    var text = pemMasked.replace(/\r\n?|\n/g, " ");
    var out = text;
    rules.forEach(function (rule) {
      var replaced = out.replace(rule.re, rule.rep);
      if (replaced !== out) {
        findings.push({ rule: rule.id, status: "REDACTED", detail: rule.label + " masked before logging." });
        out = replaced;
      }
    });
    var stripped = out.replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, "");
    if (hasControl || stripped !== out) {
      findings.push({ rule: "REDACT-CTRL", status: "STRIPPED", detail: "Control, CRLF, ANSI, or BiDi override characters normalized or removed." });
      out = stripped;
    }
    var safeFinal = out.replace(/[^A-Za-z0-9 _.<>:=\/?&-]/g, "");
    if (findings.length === 0) {
      return {
        verdict: "CLEAN",
        tone: "clean",
        summary: "No secret markers, sensitive paths, or control characters detected.",
        findings: [{ rule: "REDACT-NONE", status: "CLEAN", detail: "Input passed through without sensitive matches." }],
        preview: safeFinal
      };
    }
    return {
      verdict: "REDACTED",
      tone: "warn",
      summary: "Triggered " + findings.length + " redaction rule(s) mirroring responder.py linear-time patterns.",
      findings: findings,
      preview: safeFinal
    };
  }

  var POLICY_SCHEMA = {
    server: {
      max_body_bytes: { type: "int", min: 64, max: 65536 },
      max_headers: { type: "int", min: 8, max: 256 },
      max_request_line_bytes: { type: "int", min: 1024, max: 65536 },
      max_concurrent_requests: { type: "int", min: 1, max: 128 },
      handler_timeout_seconds: { type: "float", min: 0.25, max: 30.0 },
      request_queue_size: { type: "int", min: 8, max: 256 },
      max_pending_closes: { type: "int", min: 1, max: 512 },
      reject_linger_seconds: { type: "float", min: 0.05, max: 2.0 },
      loopback_only: { type: "bool_true" }
    },
    rate_limit: {
      max_requests: { type: "int", min: 1, max: 1000 },
      window_seconds: { type: "float", min: 1.0, max: 3600.0 },
      max_clients: { type: "int", min: 1, max: 16384 }
    },
    anomaly: {
      threshold: { type: "float", min: 0.05, max: 1.0 },
      burst_limit: { type: "int", min: 1, max: 1000 },
      burst_window_seconds: { type: "float", min: 1.0, max: 3600.0 },
      max_event_bytes: { type: "int", min: 1024, max: 16777216 },
      max_events: { type: "int", min: 1, max: 100000 }
    },
    supply_chain: {
      max_critical_file_bytes: { type: "int", min: 1024, max: 67108864 }
    },
    container_audit: {
      max_audit_file_bytes: { type: "int", min: 1024, max: 4194304 },
      max_scanned_files: { type: "int", min: 1, max: 1024 }
    }
  };

  function evaluatePolicy(raw, emitTelemetry) {
    if (!raw.trim()) {
      return { verdict: "READY", tone: "idle", summary: "Paste a TOML policy snippet matching policies/security-limits.toml.", findings: [], preview: "" };
    }
    var findings = [];
    var section = "";
    var seenKeysBySection = Object.create(null);
    var maxConcurrent = 32;
    var queueSize = 64;
    var lines = raw.split(/\r?\n/);

    for (var i = 0; i < lines.length; i += 1) {
      var noComment = lines[i].replace(/#.*$/, "").trim();
      if (!noComment) {
        continue;
      }
      if (noComment.charAt(0) === "[") {
        if (noComment.charAt(noComment.length - 1) !== "]") {
          findings.push({ rule: "POLICY-SYNTAX", status: "BLOCKED", detail: "Line " + (i + 1) + ": unclosed TOML section header." });
          continue;
        }
        section = noComment.slice(1, -1).trim();
        if (!Object.prototype.hasOwnProperty.call(seenKeysBySection, section)) {
          seenKeysBySection[section] = Object.create(null);
        }
        if (!Object.prototype.hasOwnProperty.call(POLICY_SCHEMA, section)) {
          findings.push({ rule: "POLICY-SECTION", status: "BLOCKED", detail: "Unknown section '[" + section + "]' rejected (fail-closed schema)." });
        }
        continue;
      }
      var eq = noComment.indexOf("=");
      if (eq <= 0) {
        findings.push({ rule: "POLICY-SYNTAX", status: "BLOCKED", detail: "Line " + (i + 1) + ": invalid TOML key/value assignment." });
        continue;
      }
      var key = noComment.slice(0, eq).trim();
      var val = noComment.slice(eq + 1).trim();
      if (!section || !Object.prototype.hasOwnProperty.call(POLICY_SCHEMA, section)) {
        findings.push({ rule: "POLICY-KEY", status: "BLOCKED", detail: "Key '" + key + "' outside a known policy section." });
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(seenKeysBySection[section], key)) {
        findings.push({ rule: "POLICY-DUPLICATE", status: "BLOCKED", detail: "Duplicate key '" + section + "." + key + "' rejected." });
        continue;
      }
      seenKeysBySection[section][key] = true;
      var secSchema = POLICY_SCHEMA[section];
      if (!Object.prototype.hasOwnProperty.call(secSchema, key)) {
        findings.push({ rule: "POLICY-KEY", status: "BLOCKED", detail: "Unknown key '" + section + "." + key + "' rejected." });
        continue;
      }
      var spec = secSchema[key];
      if (spec.type === "bool_true") {
        if (val !== "true") {
          findings.push({ rule: "POLICY-LOOPBACK", status: "BLOCKED", detail: "'server.loopback_only' must remain strictly true (got " + val + ")." });
        }
      } else if (spec.type === "int") {
        if (val === "true" || val === "false") {
          findings.push({ rule: "POLICY-BOOL-INT", status: "BLOCKED", detail: "'" + section + "." + key + "' rejects boolean '" + val + "' (strict type int check)." });
        } else if (!/^-?[0-9]+$/.test(val)) {
          findings.push({ rule: "POLICY-TYPE", status: "BLOCKED", detail: "'" + section + "." + key + "' must be an integer (got '" + val + "')." });
        } else {
          var n = Number(val);
          if (n < spec.min || n > spec.max) {
            findings.push({ rule: "POLICY-BOUNDS", status: "BLOCKED", detail: "'" + section + "." + key + "' = " + n + " is outside hard ceiling [" + spec.min + ", " + spec.max + "]." });
          }
          if (section === "server" && key === "max_concurrent_requests") {
            maxConcurrent = n;
          }
          if (section === "server" && key === "request_queue_size") {
            queueSize = n;
          }
        }
      } else if (spec.type === "float") {
        if (!/^-?[0-9]+(?:\.[0-9]+)?$/.test(val)) {
          findings.push({ rule: "POLICY-TYPE", status: "BLOCKED", detail: "'" + section + "." + key + "' must be a finite number (got '" + val + "')." });
        } else {
          var f = Number(val);
          if (!Number.isFinite(f) || f < spec.min || f > spec.max) {
            findings.push({ rule: "POLICY-BOUNDS", status: "BLOCKED", detail: "'" + section + "." + key + "' = " + f + " is outside [" + spec.min + ", " + spec.max + "]." });
          }
        }
      }
    }

    if (queueSize < maxConcurrent) {
      findings.push({ rule: "POLICY-QUEUE", status: "BLOCKED", detail: "'server.request_queue_size' (" + queueSize + ") must be >= max_concurrent_requests (" + maxConcurrent + ")." });
    }

    if (findings.length === 0) {
      return {
        verdict: "ALLOWED",
        tone: "clean",
        summary: "Policy snippet complies with all mirrored fail-closed hard ceilings from policy.py.",
        findings: [{ rule: "POLICY-OK", status: "VALID", detail: "All sections, keys, strict types, and bounds accepted." }],
        preview: ""
      };
    }
    return {
      verdict: "BLOCKED",
      tone: "blocked",
      summary: "Rejected fail-closed by " + findings.length + " TOML policy rule(s).",
      findings: findings,
      preview: ""
    };
  }

  function isPlaceholderVal(rawVal) {
    var trimmed = rawVal.trim().replace(/^["']|["']$/g, "");
    if (!trimmed) {
      return true;
    }
    if (trimmed.charAt(0) === "$" || trimmed.slice(0, 2) === "${" || trimmed.charAt(0) === "<") {
      return true;
    }
    var low = trimmed.toLowerCase();
    return low === "change_me" || low === "changeme" || low === "example" || low === "placeholder" || low === "redacted" || low === "none" || low === "null";
  }

  function evaluateContainer(raw, emitTelemetry) {
    if (!raw.trim()) {
      return { verdict: "READY", tone: "idle", summary: "Paste a Dockerfile, Compose/Podman YAML, or pg_hba.conf snippet to inspect.", findings: [], preview: "" };
    }
    var findings = [];
    var inCapAdd = false;
    var capAddIndent = -1;
    var lines = raw.split(/\r?\n/);
    var assignSecretRe = /\b([A-Za-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|pwd)[A-Za-z0-9_]*)\s*([:=])(?![-+?])\s*("[^"]*"|'[^']*'|[^\s;,]+)/gi;

    for (var i = 0; i < lines.length; i += 1) {
      var trimmed = lines[i].trim();
      if (!trimmed || trimmed.charAt(0) === "#" || trimmed.slice(0, 2) === "--") {
        continue;
      }
      var ln = i + 1;
      var indent = lines[i].length - lines[i].replace(/^\s*/, "").length;
      var capAddMatch = /^cap_add\s*:\s*(.*)$/i.exec(trimmed);
      if (capAddMatch) {
        inCapAdd = true;
        capAddIndent = indent;
        if (/\b(?:CAP_)?(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)\b/i.test(capAddMatch[1])) {
          findings.push({ rule: "COMPOSE-011", status: "HIGH", detail: "Dangerous Linux capability added to a container." });
        }
      } else if (inCapAdd && indent <= capAddIndent && trimmed.indexOf(":") >= 0) {
        inCapAdd = false;
      } else if (inCapAdd && trimmed.charAt(0) === "-" && /\b(?:CAP_)?(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)\b/i.test(trimmed.slice(1))) {
        findings.push({ rule: "COMPOSE-011", status: "HIGH", detail: "Dangerous Linux capability added to a container." });
      }
      var listenMatch = /^listen_addresses\s*=\s*(?:'([^']*)'|"([^"]*)"|([^#\s]+))\s*(?:#.*)?$/i.exec(trimmed);
      var listenAddresses = listenMatch ? (listenMatch[1] || listenMatch[2] || listenMatch[3] || "") : "";
      if (listenMatch && listenAddresses.split(",").some(function (address) { return address.trim() === "*"; })) {
        findings.push({ rule: "DB-005", status: "HIGH", detail: "Postgres listen_addresses includes a wildcard bind." });
      }
      if (/^FROM\s+/i.test(trimmed)) {
        var img = trimmed.replace(/^FROM\s+/i, "").split(/\s+/).filter(function (t) { return t.indexOf("--") !== 0; })[0] || "";
        var lowImg = img.toLowerCase();
        if (lowImg && lowImg !== "scratch" && lowImg.indexOf("@sha256:") < 0) {
          var lastSeg = img.split("/").pop() || "";
          if (lastSeg.indexOf(":") < 0 || /:latest$/i.test(lastSeg)) {
            findings.push({ rule: "DOCKER-002", status: "HIGH", detail: "Line " + ln + ": base image uses ':latest' or omits an explicit tag." });
          } else {
            findings.push({ rule: "DOCKER-003", status: "MEDIUM", detail: "Line " + ln + ": base image is not pinned to an immutable @sha256: digest." });
          }
        }
      }
      if (/^USER\s+(?:"(?:root|0)(?::(?:root|0|\S+))?"|'(?:root|0)(?::(?:root|0|\S+))?'|(?:root|0)(?::(?:root|0|\S+))?)\s*$/i.test(trimmed) || /^user\s*:\s*["']?(?:root|0)(?::\S+)?["']?\s*$/i.test(trimmed)) {
        findings.push({ rule: "DOCKER-001", status: "HIGH", detail: "Line " + ln + ": container configures root / UID 0 execution user." });
      }
      if (/^privileged\s*:\s*["']?true["']?\s*$/i.test(trimmed)) {
        findings.push({ rule: "COMPOSE-001", status: "CRITICAL", detail: "Line " + ln + ": privileged container mode is enabled." });
      }
      if (/^(?:network_mode|pid|ipc|userns_mode)\s*:\s*["']?host["']?\s*$/i.test(trimmed)) {
        findings.push({ rule: "COMPOSE-002", status: "HIGH", detail: "Line " + ln + ": host namespace sharing enabled." });
      }
      if (/\b(?:docker|podman)\.sock\b/i.test(trimmed)) {
        findings.push({ rule: "COMPOSE-003", status: "CRITICAL", detail: "Line " + ln + ": Docker or Podman socket mount exposes host control." });
      }
      if (/(?:0\.0\.0\.0|\[::\])(?::\d+)?/.test(trimmed)) {
        findings.push({ rule: "COMPOSE-004", status: "HIGH", detail: "Line " + ln + ": wildcard non-loopback network binding detected." });
      }
      if (/^(?:local|host(?:ssl|nossl)?)\s+\S+\s+\S+\s+(?:\S+\s+)?trust(?:\s|$)/i.test(trimmed)) {
        findings.push({ rule: "DB-001", status: "HIGH", detail: "Line " + ln + ": Postgres 'trust' authentication allows passwordless access." });
      } else if (/^(?:local|host(?:ssl|nossl)?)\s+\S+\s+\S+\s+(?:\S+\s+)?md5(?:\s|$)/i.test(trimmed)) {
        findings.push({ rule: "DB-001", status: "MEDIUM", detail: "Line " + ln + ": legacy Postgres 'md5' auth detected; prefer scram-sha-256." });
      }
      if (/\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b/i.test(trimmed)) {
        findings.push({ rule: "DB-004", status: "HIGH", detail: "Line " + ln + ": overly permissive chmod 777 / a+rwx detected." });
      }
      var sqlPassword = /\b(?:IDENTIFIED\s+BY|WITH\s+PASSWORD)\s+(['"])([^'"]*)\1/i.exec(trimmed);
      if (sqlPassword && !isPlaceholderVal(sqlPassword[2])) {
        findings.push({ rule: "DB-002", status: "HIGH", detail: "Hardcoded database password detected in init script (value redacted)." });
      }
      if (/\b(?:curl|wget)\b[^|\r\n]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|dash|zsh)\b/i.test(trimmed)) {
        findings.push({ rule: "DOCKER-004", status: "HIGH", detail: "Line " + ln + ": remote script piped directly into a shell." });
      }
      assignSecretRe.lastIndex = 0;
      var match;
      while ((match = assignSecretRe.exec(trimmed)) !== null) {
        if (!isPlaceholderVal(match[3])) {
          findings.push({ rule: "SECRET-CHECK", status: "HIGH", detail: "Line " + ln + ": hardcoded credential marker '" + match[1] + "=<redacted>' (value masked)." });
        }
      }
    }

    if (findings.length === 0) {
      return {
        verdict: "CLEAN",
        tone: "clean",
        summary: "No static violations matched (safe ${VAR:-} shell expansions are treated as placeholders).",
        findings: [{ rule: "AUDIT-OK", status: "CLEAN", detail: "Snippet passed all mirrored Dockerfile/Compose/Podman/DB-init checks." }],
        preview: ""
      };
    }
    return {
      verdict: "FINDING",
      tone: "blocked",
      summary: "Reported " + findings.length + " static finding(s) with credential values redacted.",
      findings: findings,
      preview: ""
    };
  }

  var ARENA_MODULES = {
    http: {
      label: "Raw HTTP/1.1 Request Preview",
      evaluate: evaluateHttp,
      presets: [
        {
          name: "Valid Baseline (200)",
          text: "POST /v1/status HTTP/1.1\\r\\nHost: 127.0.0.1:8765\\r\\nAuthorization: Bearer SYNTHETIC_DEMO_TOKEN_0123456789ABCDEF\\r\\nContent-Type: application/json\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\n{}"
        },
        {
          name: "Duplicate Host (R7-005)",
          text: "POST /v1/status HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nHost: evil.example\\r\\nAuthorization: Bearer SYNTHETIC_DEMO_TOKEN_0123456789ABCDEF\\r\\nContent-Type: application/json\\r\\nContent-Length: 2\\r\\n\\r\\n{}"
        },
        {
          name: "CL.TE Smuggling (400)",
          text: "POST /v1/status HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nTransfer-Encoding: chunked\\r\\nContent-Length: 2\\r\\nAuthorization: Bearer SYNTHETIC_DEMO_TOKEN_0123456789ABCDEF\\r\\nContent-Type: application/json\\r\\n\\r\\n{}"
        },
        {
          name: "Bad Header & Method",
          text: "GET /v1/status HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nBad@Header: x\\r\\n\\r\\n"
        }
      ]
    },
    redaction: {
      label: "Synthetic Log Line (Benign Fake Markers)",
      evaluate: evaluateRedaction,
      presets: [
        {
          name: "Bearer + Cookie + Path",
          text: "Authorization: Bearer SYNTHETIC_BAD_MARKER_123 Cookie: session=FAKE_COOKIE_000 https://example.invalid/?token=FAKE_QUERY_999 C:\\synthetic\\private\\note.txt"
        },
        {
          name: "JWT + Linux /etc",
          text: "hdr=eyJhbGciOiJub25lIn0.eyJzdWIiOiJzeW50aGV0aWMifQ.sig reading /etc/passwd and \\\\server\\share\\audit.log"
        },
        {
          name: "Benign Clean Line",
          text: "Optimus-Prime status ready read_only true"
        }
      ]
    },
    policy: {
      label: "TOML Security Limits Snippet",
      evaluate: evaluatePolicy,
      presets: [
        {
          name: "Valid Default",
          text: "[server]\nmax_body_bytes = 4096\nmax_concurrent_requests = 32\nrequest_queue_size = 64\nloopback_only = true\n"
        },
        {
          name: "Disable Loopback",
          text: "[server]\nloopback_only = false\n"
        },
        {
          name: "Bool-as-Int & Ceiling",
          text: "[server]\nmax_body_bytes = true\nmax_concurrent_requests = 999999\nrequest_queue_size = 16\n"
        },
        {
          name: "Unknown Key",
          text: "[server]\nunknown_setting = 1\n[rogue]\nenabled = true\n"
        }
      ]
    },
    container: {
      label: "Dockerfile / Compose / pg_hba.conf Snippet",
      evaluate: evaluateContainer,
      presets: [
        {
          name: "Repo Dockerfile (DOCKER-003)",
          text: "FROM python:3.12.10-slim\nUSER 10001:10001\nENV API_TOKEN=${API_TOKEN:-}\n"
        },
        {
          name: "Vulnerable Compose",
          text: "services:\n  demo:\n    privileged: true\n    network_mode: host\n    ports: [\"0.0.0.0:8080:8080\"]\n    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n"
        },
        {
          name: "Weak DB-Init / pg_hba",
          text: "host all all 127.0.0.1/32 trust\nchmod 777 /tmp/init.sh\n"
        },
        {
          name: "Digest-Pinned Example (Synthetic)",
          text: "# Example only — replace with real digest from docker buildx imagetools inspect\nFROM python:3.12.10-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000\nUSER 10001:10001\nENV API_TOKEN=${API_TOKEN:-}\n"
        }
      ]
    }
  };

  var activeArena = "http";
  var arenaLabel = document.getElementById("arena-input-label");
  var arenaInputHint = document.getElementById("arena-input-hint");
  var arenaInput = document.getElementById("arena-input");
  var arenaPresets = document.getElementById("arena-presets");
  var arenaVerdict = document.getElementById("arena-verdict");
  var arenaSummary = document.getElementById("arena-summary");
  var arenaFindings = document.getElementById("arena-findings");
  var arenaPreview = document.getElementById("arena-preview");

  function dispatchArenaEvent(result) {
    var ruleId = "HTTP_200_BASELINE";
    var verdict = "ALLOWED";
    if (activeArena === "http") {
      var httpFindingRules = Array.isArray(result.findings)
        ? result.findings.map(function (item) { return item.rule; }).join("|")
        : "";
      if (result.verdict === "ALLOWED") {
        ruleId = "HTTP_200_BASELINE";
      } else if (httpFindingRules.indexOf("HTTP-HOST-001") >= 0) {
        ruleId = "R7-005_DUP_HOST";
      } else if (httpFindingRules.indexOf("HTTP-TE-001") >= 0) {
        ruleId = "CL_TE_SMUGGLING";
      } else if (httpFindingRules.indexOf("HTTP-ROUTE-404") >= 0) {
        ruleId = "HTTP_ROUTE_BLOCKED";
      } else if (
        httpFindingRules.indexOf("HTTP-CL-400") >= 0
        || httpFindingRules.indexOf("HTTP-CRLF-002") >= 0
        || httpFindingRules.indexOf("HTTP-HOST-002") >= 0
      ) {
        ruleId = "HTTP_HEADER_BLOCKED";
      } else if (httpFindingRules.indexOf("HTTP-AUTH-401") >= 0) {
        ruleId = "HTTP_AUTH_BLOCKED";
      } else {
        ruleId = "HTTP_BLOCKED";
      }
      verdict = result.verdict === "ALLOWED" ? "ALLOWED" : "BLOCKED";
    } else if (activeArena === "redaction") {
      ruleId = result.verdict === "REDACTED" ? "REDACTION_FLAGGED" : "REDACTION_PASS";
      verdict = result.verdict === "REDACTED" ? "FLAGGED" : "ALLOWED";
    } else if (activeArena === "policy") {
      ruleId = result.verdict === "ALLOWED" ? "TOML_ALLOWED" : "TOML_INVALID_BOUND";
      verdict = result.verdict === "ALLOWED" ? "ALLOWED" : "BLOCKED";
    } else if (activeArena === "container") {
      var hasFindings = result.verdict !== "CLEAN" && Array.isArray(result.findings) && result.findings.length > 0;
      ruleId = hasFindings ? "CONTAINER_AUDIT_FLAG" : "CONTAINER_AUDIT_CLEAN";
      verdict = hasFindings ? "FLAGGED" : "ALLOWED";
    }
    window.dispatchEvent(new CustomEvent("optimus:arena-event", {
      detail: { tab: activeArena, rule: ruleId, verdict: verdict }
    }));
  }

  function renderArenaResult(result, emitTelemetry) {
    if (!arenaVerdict || !arenaSummary || !arenaFindings || !arenaPreview) {
      return;
    }
    if (emitTelemetry && result && result.verdict !== "READY") {
      dispatchArenaEvent(result);
    }
    arenaVerdict.textContent = result.verdict;
    arenaVerdict.className = "status-pill status-" + result.tone;
    arenaSummary.textContent = result.summary;
    clearEl(arenaFindings);
    result.findings.forEach(function (item) {
      var card = makeEl("div", "finding-item");
      var top = makeEl("div", "finding-top");
      top.appendChild(makeEl("span", "finding-rule", item.rule));
      top.appendChild(makeEl("span", "status-pill status-" + (result.tone === "clean" ? "clean" : result.tone === "warn" ? "warn" : "blocked"), item.status));
      card.appendChild(top);
      card.appendChild(makeEl("div", "muted", item.detail));
      arenaFindings.appendChild(card);
    });
    if (result.preview) {
      arenaPreview.textContent = result.preview;
      arenaPreview.classList.remove("hidden");
    } else {
      arenaPreview.textContent = "";
      arenaPreview.classList.add("hidden");
    }
  }

  function loadArenaModule(key) {
    activeArena = key;
    var mod = ARENA_MODULES[key];
    if (!mod || !arenaLabel || !arenaInput || !arenaPresets) {
      return;
    }
    arenaLabel.textContent = mod.label;
    if (arenaInputHint) {
      arenaInputHint.textContent = key === "redaction"
        ? "Paste literal text; backslash sequences are preserved"
        : "Use \\r\\n escape or newlines";
    }
    clearEl(arenaPresets);
    mod.presets.forEach(function (preset) {
      var pBtn = makeEl("button", "preset-btn", preset.name);
      pBtn.type = "button";
      pBtn.addEventListener("click", function () {
        arenaInput.value = preset.text;
        renderArenaResult(mod.evaluate(preset.text, false), false);
      });
      arenaPresets.appendChild(pBtn);
    });
    arenaInput.value = mod.presets[0].text;
    renderArenaResult(mod.evaluate(arenaInput.value, false), false);
  }

  document.querySelectorAll(".arena-tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      document.querySelectorAll(".arena-tab").forEach(function (other) {
        other.classList.remove("active");
        other.setAttribute("aria-selected", "false");
      });
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");
      loadArenaModule(tab.getAttribute("data-arena") || "http");
    });
  });

  var runBtn = document.getElementById("arena-run");
  if (runBtn && arenaInput) {
    runBtn.addEventListener("click", function () {
      renderArenaResult(ARENA_MODULES[activeArena].evaluate(arenaInput.value, true), true);
    });
  }
  var clearBtn = document.getElementById("arena-clear");
  if (clearBtn && arenaInput) {
    clearBtn.addEventListener("click", function () {
      arenaInput.value = "";
      renderArenaResult(ARENA_MODULES[activeArena].evaluate("", false), false);
    });
  }
  loadArenaModule("http");

  // Open Challenge OS snippets
  var CHALLENGE_SNIPPETS = {
    win: [
      "git clone https://github.com/dewangannitin858-create/Optimus-Prime.git",
      "cd Optimus-Prime",
      "python -m pip install -e \".[dev]\"",
      "powershell -ExecutionPolicy Bypass -File scripts\\deploy.ps1",
      "pytest -v",
      "powershell -ExecutionPolicy Bypass -File scripts\\stop.ps1"
    ].join("\n"),
    unix: [
      "git clone https://github.com/dewangannitin858-create/Optimus-Prime.git",
      "cd Optimus-Prime",
      "python3 -m pip install -e \".[dev]\"",
      "./scripts/deploy.sh",
      "pytest -v",
      "./scripts/stop.sh"
    ].join("\n")
  };

  var challengeCode = document.getElementById("challenge-code");
  function setChallengeOs(os) {
    if (challengeCode) {
      challengeCode.textContent = CHALLENGE_SNIPPETS[os] || CHALLENGE_SNIPPETS.win;
    }
  }
  document.querySelectorAll(".mini-tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      document.querySelectorAll(".mini-tab").forEach(function (other) {
        other.classList.remove("active");
        other.setAttribute("aria-selected", "false");
      });
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");
      setChallengeOs(tab.getAttribute("data-chal-os") || "win");
    });
  });
  setChallengeOs("win");

  // Install & Integrate Anywhere tabs (100% verified symbols & flags)
  var INSTALL_TABS = {
    windows: {
      desc: "Run the full loopback lifecycle on Windows with Python 3.12+ and PowerShell.",
      code: [
        "git clone https://github.com/dewangannitin858-create/Optimus-Prime.git",
        "cd Optimus-Prime",
        "python -m venv .venv",
        ".\\.venv\\Scripts\\Activate.ps1",
        "python -m pip install -e \".[dev]\"",
        "powershell -ExecutionPolicy Bypass -File scripts\\deploy.ps1",
        "powershell -ExecutionPolicy Bypass -File scripts\\verify.ps1",
        "powershell -ExecutionPolicy Bypass -File scripts\\stop.ps1"
      ].join("\n"),
      note: "deploy.ps1 generates an ephemeral CSPRNG token in memory if OPTIMUS_PRIME_API_TOKEN is unset and writes only non-secret PID/port metadata to .runtime/server.json."
    },
    unix: {
      desc: "Deploy and verify on Linux or macOS using POSIX shell scripts or Makefile targets.",
      code: [
        "git clone https://github.com/dewangannitin858-create/Optimus-Prime.git",
        "cd Optimus-Prime",
        "python3 -m venv .venv && . .venv/bin/activate",
        "python3 -m pip install -e \".[dev]\"",
        "./scripts/deploy.sh",
        "./scripts/verify.sh",
        "./scripts/stop.sh",
        "# Or via Makefile: make install / make deploy / make verify / make stop"
      ].join("\n"),
      note: "All scripts enforce strict error handling, quoting, and loopback-only binds (127.0.0.1)."
    },
    cli: {
      desc: "Pipe deterministic JSON outputs from optimus-prime directly into scripts or other security tooling.",
      code: [
        "optimus-prime --help",
        "optimus-prime --playbook normal-audit.yaml --host 127.0.0.1 --json",
        "optimus-prime --sbom",
        "optimus-prime --audit-containers .",
        "optimus-prime --analyze-events path/to/events.jsonl",
        "optimus-prime --export-report reports/optimus-report.html"
      ].join("\n"),
      note: "Verified flags from optimus_prime_cli.__main__. --sbom, --audit-containers, and --analyze-events always emit deterministic JSON and write zero files."
    },
    python: {
      desc: "Import real exported symbols directly from the modular packages into your own Python 3.12+ tool.",
      code: [
        "from pathlib import Path",
        "from optimus_prime_doctor import (",
        "    load_security_policy,",
        "    audit_containers,",
        "    generate_supply_chain_manifest,",
        "    verify_supply_chain_manifest,",
        "    analyze_jsonl_events,",
        ")",
        "from optimus_prime_deception import DecoyResponder, TarpitLogger",
        "from optimus_prime_server import create_server, RateLimiter, verify_bearer_token",
        "from optimus_prime_litellm import OllamaRouter",
        "",
        "policy = load_security_policy(Path(\"policies/security-limits.toml\"))",
        "audit = audit_containers(Path(\".\"))",
        "manifest = generate_supply_chain_manifest(Path(\".\"))"
      ].join("\n"),
      note: "Also exported: append_audit_event, export_audit_checkpoint, verify_audit_log, verify_audit_checkpoint, export_static_report, AnomalyDetector, BehavioralBaseline, load_playbook, containment_node (dry_run=True), and auto_patcher_node (dry_run=True)."
    },
    ci: {
      desc: "Add read-only defensive checks to GitHub Actions with minimal permissions.",
      code: [
        "permissions:",
        "  contents: read",
        "jobs:",
        "  verify:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@<40-char-sha>",
        "      - uses: actions/setup-python@<40-char-sha>",
        "        with: { python-version: '3.12' }",
        "      - run: python -m pip install -e \".[dev]\"",
        "      - run: python -m compileall -q packages tests scripts",
        "      - run: pytest -v",
        "      - run: optimus-prime --audit-containers",
        "      - run: optimus-prime --sbom > /dev/null"
      ].join("\n"),
      note: "Optimus-Prime's own .github/workflows/ci.yml pins actions to full 40-char lowercase commit SHAs (enforced by ATK-100) and also runs bash -n + LF checks on scripts/*.sh."
    }
  };

  var installDesc = document.getElementById("install-desc");
  var installCode = document.getElementById("install-code");
  var installNote = document.getElementById("install-note");
  function setInstallTab(key) {
    var data = INSTALL_TABS[key] || INSTALL_TABS.windows;
    if (installDesc) {
      installDesc.textContent = data.desc;
    }
    if (installCode) {
      installCode.textContent = data.code;
    }
    if (installNote) {
      installNote.textContent = data.note;
    }
  }
  document.querySelectorAll(".install-tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      document.querySelectorAll(".install-tab").forEach(function (other) {
        other.classList.remove("active");
        other.setAttribute("aria-selected", "false");
      });
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");
      setInstallTab(tab.getAttribute("data-install") || "windows");
    });
  });
  setInstallTab("windows");

  // Copy-to-clipboard buttons (graceful fallback on file://)
  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var target = targetId ? document.getElementById(targetId) : null;
      if (!target) {
        return;
      }
      var text = target.textContent || "";
      function flash(label) {
        btn.textContent = label;
        window.setTimeout(function () {
          btn.textContent = "Copy";
        }, 1400);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () { flash("Copied!"); },
          function () { selectNode(target); flash("Selected"); }
        );
      } else {
        selectNode(target);
        flash("Selected");
      }
    });
  });

  function selectNode(node) {
    if (!window.getSelection) {
      return;
    }
    var range = document.createRange();
    range.selectNodeContents(node);
    var sel = window.getSelection();
    if (sel) {
      sel.removeAllRanges();
      sel.addRange(range);
    }
  }
})();
