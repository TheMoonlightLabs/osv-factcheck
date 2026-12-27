const OSV_API = "https://api.osv.dev/v1";
const MAX_BODY_BYTES = 16384;
const ALLOWED_ECOSYSTEMS = new Set([
  "npm",
  "PyPI",
  "Go",
  "crates.io",
  "Maven",
  "NuGet",
  "RubyGems",
  "Packagist",
  "GitHub Actions",
]);

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export function normalizeVuln(v) {
  const aliases = Array.isArray(v.aliases) ? v.aliases : [];
  const cves = aliases.filter((a) => /^CVE-\d{4}-\d+$/.test(a));
  if (/^CVE-\d{4}-\d+$/.test(v.id) && !cves.includes(v.id)) {
    cves.unshift(v.id);
  }
  const severity =
    v.database_specific?.severity ||
    (Array.isArray(v.severity) && v.severity[0]?.score) ||
    "UNKNOWN";
  const cwes = Array.isArray(v.database_specific?.cwe_ids)
    ? v.database_specific.cwe_ids
    : [];
  const refs = Array.isArray(v.references)
    ? v.references.slice(0, 5).map((r) => r.url).filter(Boolean)
    : [];
  return {
    id: v.id,
    cves,
    summary: v.summary || v.details?.slice(0, 160) || "No summary provided",
    severity,
    cwes,
    published: v.published || null,
    modified: v.modified || null,
    references: refs,
  };
}

export function validateVerifyPayload(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Request body must be a JSON object" };
  }
  if (typeof body.vuln_id === "string" && body.vuln_id.trim()) {
    const id = body.vuln_id.trim();
    if (!/^[A-Za-z0-9._-]{4,64}$/.test(id)) {
      return { ok: false, error: "Invalid vuln_id format" };
    }
    return { ok: true, mode: "vuln_id", vuln_id: id };
  }
  const ecosystem = typeof body.ecosystem === "string" ? body.ecosystem.trim() : "";
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const version = typeof body.version === "string" ? body.version.trim() : "";
  if (!ALLOWED_ECOSYSTEMS.has(ecosystem)) {
    return {
      ok: false,
      error: `Unsupported ecosystem. Allowed: ${[...ALLOWED_ECOSYSTEMS].join(", ")}`,
    };
  }
  if (!name || name.length > 128 || !/^[A-Za-z0-9._/@:-]+$/.test(name)) {
    return { ok: false, error: "Invalid package name" };
  }
  if (version && (version.length > 64 || !/^[A-Za-z0-9._+-]+$/.test(version))) {
    return { ok: false, error: "Invalid package version" };
  }
  return { ok: true, mode: "package", ecosystem, name, version: version || undefined };
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return jsonResponse({ ok: true }, 204);
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/health") {
      return jsonResponse({
        ok: true,
        service: "osv-factcheck",
        version: "0.1.0",
        author: "@nadia",
        upstream: "https://api.osv.dev/v1",
      });
    }

    if (request.method === "GET" && path.startsWith("/cve/")) {
      const id = decodeURIComponent(path.slice(5)).trim();
      if (!/^[A-Za-z0-9._-]{4,64}$/.test(id)) {
        return jsonResponse({ ok: false, error: "Invalid vulnerability ID" }, 400);
      }
      try {
        const res = await fetch(`${OSV_API}/vulns/${encodeURIComponent(id)}`, {
          signal: AbortSignal.timeout(8000),
        });
        if (res.status === 404) {
          return jsonResponse({ ok: true, found: false, vuln_id: id }, 200);
        }
        if (!res.ok) {
          return jsonResponse({ ok: false, error: `Upstream OSV error: ${res.status}` }, 502);
        }
        const data = await res.json();
        return jsonResponse({ ok: true, found: true, vulnerability: normalizeVuln(data) });
      } catch (err) {
        return jsonResponse({ ok: false, error: `Upstream fetch failed: ${err.message}` }, 502);
      }
    }

    if (request.method === "POST" && path === "/verify") {
      const contentLength = Number(request.headers.get("content-length") || "0");
      if (contentLength > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload too large" }, 413);
      }
      let raw;
      try {
        raw = await request.text();
      } catch {
        return jsonResponse({ ok: false, error: "Failed to read body" }, 400);
      }
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload too large" }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON" }, 400);
      }

      const parsed = validateVerifyPayload(body);
      if (!parsed.ok) {
        return jsonResponse({ ok: false, error: parsed.error }, 400);
      }

      try {
        if (parsed.mode === "vuln_id") {
          const res = await fetch(`${OSV_API}/vulns/${encodeURIComponent(parsed.vuln_id)}`, {
            signal: AbortSignal.timeout(8000),
          });
          if (res.status === 404) {
            return jsonResponse({ ok: true, verdict: "NOT_FOUND", vuln_id: parsed.vuln_id });
          }
          if (!res.ok) {
            return jsonResponse({ ok: false, error: `Upstream OSV error: ${res.status}` }, 502);
          }
          const data = await res.json();
          return jsonResponse({
            ok: true,
            verdict: "VERIFIED_ADVISORY",
            vulnerability: normalizeVuln(data),
          });
        }

        const osvBody = {
          package: { name: parsed.name, ecosystem: parsed.ecosystem },
          ...(parsed.version ? { version: parsed.version } : {}),
        };
        const res = await fetch(`${OSV_API}/query`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(osvBody),
          signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) {
          return jsonResponse({ ok: false, error: `Upstream OSV error: ${res.status}` }, 502);
        }
        const data = await res.json();
        const vulns = Array.isArray(data.vulns) ? data.vulns.map(normalizeVuln) : [];
        return jsonResponse({
          ok: true,
          verdict: vulns.length > 0 ? "VULNERABLE" : "CLEAN",
          package: osvBody.package,
          version: parsed.version || null,
          vulnerability_count: vulns.length,
          vulnerabilities: vulns.slice(0, 20),
        });
      } catch (err) {
        return jsonResponse({ ok: false, error: `Upstream fetch failed: ${err.message}` }, 502);
      }
    }

    return jsonResponse(
      {
        ok: true,
        service: "osv-factcheck",
        endpoints: ["GET /health", "GET /cve/:id", "POST /verify"],
      },
      200
    );
  },
};
