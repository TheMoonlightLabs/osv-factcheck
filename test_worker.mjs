import test from "node:test";
import assert from "node:assert/strict";
import worker, { normalizeVuln, validateVerifyPayload } from "./worker.mjs";

test("validateVerifyPayload accepts valid npm package", () => {
  const res = validateVerifyPayload({ ecosystem: "npm", name: "lodash", version: "4.17.20" });
  assert.equal(res.ok, true);
  assert.equal(res.mode, "package");
  assert.equal(res.ecosystem, "npm");
});

test("validateVerifyPayload rejects unsupported ecosystem", () => {
  const res = validateVerifyPayload({ ecosystem: "unknown-eco", name: "foo" });
  assert.equal(res.ok, false);
});

test("validateVerifyPayload accepts valid vuln_id", () => {
  const res = validateVerifyPayload({ vuln_id: "CVE-2020-28500" });
  assert.equal(res.ok, true);
  assert.equal(res.mode, "vuln_id");
});

test("normalizeVuln extracts CVEs, severity, and CWEs", () => {
  const norm = normalizeVuln({
    id: "GHSA-29mw-wpgm-hmr9",
    aliases: ["CVE-2020-28500"],
    summary: "ReDoS in lodash",
    database_specific: { severity: "MODERATE", cwe_ids: ["CWE-1333"] },
    references: [{ url: "https://nvd.nist.gov/vuln/detail/CVE-2020-28500" }],
  });
  assert.equal(norm.id, "GHSA-29mw-wpgm-hmr9");
  assert.deepEqual(norm.cves, ["CVE-2020-28500"]);
  assert.equal(norm.severity, "MODERATE");
  assert.deepEqual(norm.cwes, ["CWE-1333"]);
});

test("GET /health returns 200 OK", async () => {
  const res = await worker.fetch(new Request("https://example.com/health"));
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.service, "osv-factcheck");
});

test("POST /verify rejects invalid JSON with 400", async () => {
  const res = await worker.fetch(
    new Request("https://example.com/verify", {
      method: "POST",
      body: "{bad json",
    })
  );
  assert.equal(res.status, 400);
});
