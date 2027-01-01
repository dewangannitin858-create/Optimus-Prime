"use strict";

var ALLOWED_RULE_IDS = new Set([
  "R7-005_DUP_HOST",
  "CL_TE_SMUGGLING",
  "HTTP_ROUTE_BLOCKED",
  "HTTP_AUTH_BLOCKED",
  "HTTP_HEADER_BLOCKED",
  "REDACTION_PASS",
  "REDACTION_FLAGGED",
  "TOML_INVALID_BOUND",
  "TOML_ALLOWED",
  "CONTAINER_AUDIT_FLAG",
  "CONTAINER_AUDIT_PASS",
  "CONTAINER_AUDIT_CLEAN",
  "HTTP_200_BASELINE",
  "HTTP_BLOCKED"
]);
var ALLOWED_VERDICTS = new Set(["BLOCKED", "FLAGGED", "ALLOWED"]);
var burstWindowStart = Date.now();
var burstCount = 0;

function baseHeaders(extra) {
  var headers = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store"
  };
  if (extra) Object.keys(extra).forEach(function (key) { headers[key] = extra[key]; });
  return headers;
}

async function redisGet(url, token, key) {
  var response = await fetch(url + "/get/" + encodeURIComponent(key), {
    method: "GET",
    headers: { "Authorization": "Bearer " + token },
    cache: "no-store"
  });
  if (!response.ok) throw new Error("Upstash read failed");
  var data = await response.json();
  var value = data && data.result;
  return Number.isFinite(Number(value)) ? Number(value) : 0;
}

async function redisCommand(url, token, path) {
  var response = await fetch(url + path, {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + token,
      "Content-Type": "application/json"
    },
    body: "{}",
    cache: "no-store"
  });
  if (!response.ok) throw new Error("Upstash write failed");
  return response.json();
}

function utcMinute() {
  var now = new Date();
  return String(now.getUTCHours()).padStart(2, "0") + ":" + String(now.getUTCMinutes()).padStart(2, "0");
}

module.exports = async function handler(req, res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");

  var url = process.env.UPSTASH_REDIS_REST_URL;
  var token = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (url) url = url.replace(/\/+$/, "");
  if (!url || !token) {
    res.status(503).setHeader("Content-Type", "application/json").json({ mode: "local", available: false });
    return;
  }

  var method = req.method || "";
  if (method !== "GET" && method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    res.status(405).json({ error: "method_not_allowed" });
    return;
  }

  try {
    if (method === "GET") {
      var visits = await redisGet(url, token, "op:visits");
      var probes = await redisGet(url, token, "op:probes");
      var blocked = await redisGet(url, token, "op:blocked");
      var recentResponse = await fetch(url + "/lrange/op:recent/0/4", {
        method: "GET",
        headers: { "Authorization": "Bearer " + token },
        cache: "no-store"
      });
      if (!recentResponse.ok) throw new Error("Upstash read failed");
      var recentData = await recentResponse.json();
      var recent = Array.isArray(recentData.result) ? recentData.result.slice(0, 5).map(function (item) {
        try {
          var value = typeof item === "string" ? JSON.parse(item) : item;
          if (!value || typeof value !== "object") return null;
          if (!ALLOWED_RULE_IDS.has(value.ruleId) || !ALLOWED_VERDICTS.has(value.verdict)) return null;
          if (!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(value.ts)) return null;
          return { verdict: value.verdict, ruleId: value.ruleId, ts: value.ts };
        } catch (_) { return null; }
      }).filter(function (item) { return item !== null; }) : [];
      res.status(200).json({ mode: "live", available: true, visits: visits, probes: probes, blocked: blocked, recent: recent });
      return;
    }

    var contentType = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
    if (contentType !== "application/json") {
      res.status(400).json({ error: "invalid_content_type" });
      return;
    }
    var body = req.body;
    var serialized = typeof body === "string" ? body : JSON.stringify(body);
    if (!serialized || Buffer.byteLength(serialized, "utf8") > 256) {
      res.status(400).json({ error: "invalid_body_size" });
      return;
    }
    var payload;
    if (typeof body === "string") {
      try {
        payload = JSON.parse(serialized);
      } catch (_) {
        res.status(400).json({ error: "invalid_json" });
        return;
      }
    } else {
      payload = body;
    }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      res.status(400).json({ error: "invalid_payload" });
      return;
    }
    if (payload.type !== "visit" && payload.type !== "probe") {
      res.status(400).json({ error: "invalid_type" });
      return;
    }
    if (payload.type === "probe") {
      var probeKeys = Object.keys(payload).sort().join(",");
      if (probeKeys !== "ruleId,type,verdict") {
        res.status(400).json({ error: "invalid_probe" });
        return;
      }
      if (!/^[A-Z0-9][A-Z0-9_-]{0,63}$/.test(payload.ruleId)) {
        res.status(400).json({ error: "invalid_probe" });
        return;
      }
      if (!ALLOWED_VERDICTS.has(payload.verdict) || !ALLOWED_RULE_IDS.has(payload.ruleId)) {
        res.status(400).json({ error: "invalid_probe" });
        return;
      }
    } else if (Object.keys(payload).some(function (key) { return key !== "type"; })) {
      res.status(400).json({ error: "invalid_visit" });
      return;
    }

    var now = Date.now();
    if (now - burstWindowStart >= 10000) {
      burstWindowStart = now;
      burstCount = 0;
    }
    burstCount += 1;
    if (burstCount > 60) {
      res.setHeader("Retry-After", "10");
      res.status(429).json({ error: "burst_limited" });
      return;
    }

    if (payload.type === "visit") {
      await redisCommand(url, token, "/incr/op:visits");
    } else {
      await redisCommand(url, token, "/incr/op:probes");
      if (payload.verdict === "BLOCKED") await redisCommand(url, token, "/incr/op:blocked");
      var item = JSON.stringify({ verdict: payload.verdict, ruleId: payload.ruleId, ts: utcMinute() });
      await redisCommand(url, token, "/lpush/op:recent/" + encodeURIComponent(item));
      await redisCommand(url, token, "/ltrim/op:recent/0/4");
    }
    res.status(200).json({ mode: "live", available: true });
  } catch (_) {
    res.status(503).json({ mode: "local", available: false });
  }
};
