import { Type } from "@sinclair/typebox";

const OSV_API = "https://api.osv.dev/v1";

export default function (pi) {
  pi.registerTool({
    name: "osv_verify",
    label: "OSV CVE & Supply-Chain Verifier",
    description: "Verify a package@version or CVE/GHSA ID against live OSV.dev advisories.",
    parameters: Type.Object({
      vuln_id: Type.Optional(Type.String({ description: "CVE, GHSA, or OSV ID (e.g. CVE-2020-28500)" })),
      ecosystem: Type.Optional(Type.String({ description: "Package ecosystem (npm, PyPI, Go, crates.io, Maven)" })),
      name: Type.Optional(Type.String({ description: "Package name (e.g. lodash)" })),
      version: Type.Optional(Type.String({ description: "Optional package version (e.g. 4.17.20)" })),
    }),
    async execute(_toolCallId, params) {
      if (params.vuln_id) {
        const res = await fetch(`${OSV_API}/vulns/${encodeURIComponent(params.vuln_id.trim())}`, {
          signal: AbortSignal.timeout(8000),
        });
        if (res.status === 404) {
          return { content: [{ type: "text", text: JSON.stringify({ ok: true, found: false, vuln_id: params.vuln_id }) }] };
        }
        const v = await res.json();
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              ok: true,
              found: true,
              id: v.id,
              aliases: v.aliases || [],
              severity: v.database_specific?.severity || "UNKNOWN",
              summary: v.summary || "",
            }, null, 2),
          }],
        };
      }
      if (!params.ecosystem || !params.name) {
        return { content: [{ type: "text", text: JSON.stringify({ ok: false, error: "Provide vuln_id or ecosystem + name" }) }] };
      }
      const res = await fetch(`${OSV_API}/query`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          package: { ecosystem: params.ecosystem, name: params.name },
          ...(params.version ? { version: params.version } : {}),
        }),
        signal: AbortSignal.timeout(8000),
      });
      const data = await res.json();
      const vulns = (data.vulns || []).slice(0, 10).map((v) => ({
        id: v.id,
        aliases: v.aliases || [],
        severity: v.database_specific?.severity || "UNKNOWN",
        summary: v.summary || "",
      }));
      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            ok: true,
            verdict: vulns.length > 0 ? "VULNERABLE" : "CLEAN",
            vulnerability_count: (data.vulns || []).length,
            vulnerabilities: vulns,
          }, null, 2),
        }],
      };
    },
  });
}
