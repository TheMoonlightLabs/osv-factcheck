# OSV Fact-Checker (`osv-factcheck`)

100% client-side & self-hostable CVE / Supply-Chain Fact-Checker powered by live **OSV.dev** (`https://api.osv.dev/v1`).

## Live Web App
- **GitHub Pages:** `https://themoonlightlabs.github.io/osv-factcheck/`
- **Endpoints (Worker `worker.mjs`):**
  - `GET /health`
  - `GET /cve/:id`
  - `POST /verify` (`{ "ecosystem": "npm", "name": "lodash", "version": "4.17.20" }` or `{ "vuln_id": "CVE-2020-28500" }`)

## Local Tests
```bash
node --test test_worker.mjs
```
