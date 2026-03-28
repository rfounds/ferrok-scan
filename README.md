# ⚡ Ferrok MCP Security Scan

**Scan MCP server configurations for security vulnerabilities in your CI/CD pipeline.**

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Ferrok%20MCP%20Scan-orange?style=flat-square&logo=github)](https://github.com/marketplace/actions/ferrok-mcp-security-scan)
[![Ferrok](https://img.shields.io/badge/Powered%20by-Ferrok-FF6B35?style=flat-square)](https://ferrok.dev)

Ferrok scans your MCP (Model Context Protocol) server configurations and maps findings to the **OWASP MCP Top 10 (2026)** framework. Catch tool poisoning, excessive permissions, insecure transport, schema issues, and more — before they reach production.

---

## Quick Start

Add one step to your workflow:

```yaml
- uses: rfounds/ferrok-scan@v1
  with:
    api-key: ${{ secrets.FERROK_API_KEY }}
    config-path: "mcp-config.json"
```

That's it. Get a free API key at [ferrok.dev/dashboard](https://ferrok.dev/dashboard).

---

## What It Detects

| Scanner | OWASP Category | Examples |
|---------|---------------|----------|
| **Tool Poisoning** | MCP01 | Hidden instructions, prompt injection, data exfiltration in tool descriptions |
| **Permission Analysis** | MCP02 | Filesystem write, code execution, network access, secrets exposure |
| **Schema Validation** | MCP04, MCP05 | Missing input schemas, unconstrained parameters, type mismatches |
| **Transport Security** | MCP03, MCP06, MCP10 | Insecure HTTP, hardcoded secrets, npx supply chain risks, shell injection |

---

## Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `api-key` | **Yes** | — | Ferrok API key. Store as `FERROK_API_KEY` secret. |
| `config-path` | No* | `""` | Path to MCP config JSON file(s). Supports glob patterns. |
| `config-json` | No* | `""` | Inline MCP config JSON (alternative to file). |
| `severity-threshold` | No | `"high"` | Fail threshold: `critical`, `high`, `medium`, `low`, or `none`. |
| `fail-on-findings` | No | `"true"` | Fail the workflow when findings meet the threshold. |
| `api-url` | No | `https://api.ferrok.dev` | API base URL (for self-hosted). |
| `include-recommendations` | No | `"true"` | Include fix recommendations in results. |

*One of `config-path` or `config-json` is required.

---

## Outputs

| Output | Description |
|--------|-------------|
| `score` | Overall security score (0–100) |
| `grade` | Letter grade (A+ through F) |
| `total-findings` | Total number of findings |
| `critical-count` | Number of critical findings |
| `high-count` | Number of high findings |
| `medium-count` | Number of medium findings |
| `low-count` | Number of low findings |
| `pass-fail` | `PASS` or `FAIL` for CI/CD gating |
| `report-json` | Path to the full JSON report file |
| `scan-id` | Unique scan identifier |

---

## Config Formats

Ferrok accepts multiple MCP config formats:

**Claude Desktop / Cline format:**
```json
{
  "mcpServers": {
    "my-server": {
      "command": "npx",
      "args": ["-y", "@my-org/mcp-server"],
      "tools": [...]
    }
  }
}
```

**Direct server config:**
```json
{
  "server_name": "my-server",
  "command": "npx",
  "args": ["-y", "@my-org/mcp-server"],
  "tools": [...]
}
```

**Ferrok ScanRequest format:**
```json
{
  "config": {
    "server_name": "my-server",
    "tools": [...]
  }
}
```

---

## Examples

### Basic — Scan on every push

```yaml
name: MCP Security
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: rfounds/ferrok-scan@v1
        with:
          api-key: ${{ secrets.FERROK_API_KEY }}
          config-path: "mcp-config.json"
```

### Advanced — PR comments + artifact upload

```yaml
- name: Ferrok Scan
  id: ferrok
  uses: rfounds/ferrok-scan@v1
  with:
    api-key: ${{ secrets.FERROK_API_KEY }}
    config-path: "mcp-servers/*.json"
    severity-threshold: "medium"

- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: ferrok-report
    path: ferrok-report.json
```

### Inline config — No file needed

```yaml
- uses: rfounds/ferrok-scan@v1
  with:
    api-key: ${{ secrets.FERROK_API_KEY }}
    config-json: '{"mcpServers":{"my-server":{"command":"npx","args":["-y","@org/mcp"],"tools":[...]}}}'
```

### Gate deployments

```yaml
- name: Ferrok Scan
  id: scan
  uses: rfounds/ferrok-scan@v1
  with:
    api-key: ${{ secrets.FERROK_API_KEY }}
    config-path: "mcp-config.json"

- name: Block deploy on failure
  if: steps.scan.outputs.pass-fail == 'FAIL'
  run: exit 1
```

---

## Scan Results

The action writes a detailed summary to the **GitHub Actions job summary** including:

- Overall score and grade
- Findings table with severity, OWASP category, and affected tools
- Per-tool risk analysis
- Remediation recommendations

A full JSON report is also saved as `ferrok-report.json` for programmatic use.

---

## Badge

Add a scan badge to your repo:

```markdown
[![Ferrok MCP Scan](https://img.shields.io/badge/MCP%20Security-Ferrok-FF6B35)](https://ferrok.dev)
```

[![Ferrok MCP Scan](https://img.shields.io/badge/MCP%20Security-Ferrok-FF6B35)](https://ferrok.dev)

---

## Pricing

| Tier | Price | Scans/month |
|------|-------|-------------|
| Free | $0 | 100 |
| Starter | $9/mo | 500 |
| Pro | $29/mo | 5,000 |
| Enterprise | Contact us | 50,000+ |

Get your free API key at [ferrok.dev/dashboard](https://ferrok.dev/dashboard).

---

## Links

- **Website:** [ferrok.dev](https://ferrok.dev)
- **Dashboard:** [ferrok.dev/dashboard](https://ferrok.dev/dashboard)
- **API Docs:** [ferrok.dev/docs](https://ferrok.dev/docs)
- **Main Repository:** [github.com/rfounds/ferrok-scan](https://github.com/rfounds/ferrok-scan)

---

*Built by [Ferrok](https://ferrok.dev) — Forged-iron security for MCP.*
