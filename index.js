/**
 * Ferrok MCP Security Scan — GitHub Action
 *
 * Scans MCP server configurations for security vulnerabilities using the
 * Ferrok API (ferrok.dev). Maps findings to the OWASP MCP Top 10 framework.
 *
 * Usage: Add to your workflow with `uses: ferrok/ferrok-scan@v1`
 */

const https = require("https");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { URL } = require("url");

// ---------------------------------------------------------------------------
// GitHub Actions helpers (no external dependencies)
// ---------------------------------------------------------------------------

function getInput(name, required = false) {
  const val = process.env[`INPUT_${name.replace(/-/g, "_").toUpperCase()}`] || "";
  if (required && !val) {
    setFailed(`Input '${name}' is required but was not provided.`);
    process.exit(1);
  }
  return val.trim();
}

function setOutput(name, value) {
  const filePath = process.env.GITHUB_OUTPUT;
  if (filePath) {
    fs.appendFileSync(filePath, `${name}=${value}\n`);
  }
}

function setFailed(message) {
  process.stdout.write(`::error::${message}\n`);
  process.exitCode = 1;
}

function warning(message) {
  process.stdout.write(`::warning::${message}\n`);
}

function info(message) {
  process.stdout.write(`${message}\n`);
}

function startGroup(name) {
  process.stdout.write(`::group::${name}\n`);
}

function endGroup() {
  process.stdout.write(`::endgroup::\n`);
}

// ---------------------------------------------------------------------------
// HTTP request helper (zero dependencies)
// ---------------------------------------------------------------------------

function request(url, options, body) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const mod = parsed.protocol === "https:" ? https : http;
    const req = mod.request(url, options, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode, body: data, headers: res.headers }));
    });
    req.on("error", reject);
    req.setTimeout(60000, () => {
      req.destroy(new Error("Request timed out after 60s"));
    });
    if (body) req.write(body);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// Glob helper for config-path (simple pattern matching)
// ---------------------------------------------------------------------------

function globFiles(pattern, cwd) {
  const results = [];
  if (pattern.includes("*")) {
    const dir = path.dirname(pattern.replace(/\*/g, ""));
    const base = cwd ? path.resolve(cwd, dir || ".") : path.resolve(dir || ".");
    const regex = new RegExp(
      "^" + pattern.split("*").map(s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$"
    );
    if (fs.existsSync(base)) {
      walkDir(base, (file) => {
        const rel = path.relative(cwd || process.cwd(), file);
        if (regex.test(rel) || file.endsWith(".json")) results.push(file);
      });
    }
  } else {
    const resolved = cwd ? path.resolve(cwd, pattern) : path.resolve(pattern);
    if (fs.existsSync(resolved)) results.push(resolved);
  }
  return results;
}

function walkDir(dir, callback) {
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walkDir(full, callback);
      else if (entry.isFile() && entry.name.endsWith(".json")) callback(full);
    }
  } catch {
    // skip unreadable directories
  }
}

// ---------------------------------------------------------------------------
// Parse MCP config from various formats
// ---------------------------------------------------------------------------

function parseMCPConfig(raw) {
  const parsed = JSON.parse(raw);

  // If it's already a Ferrok ScanRequest shape, return the config directly
  if (parsed.config && (parsed.config.tools || parsed.config.server_name)) {
    return parsed.config;
  }

  // Claude Desktop / Cline format: { "mcpServers": { "name": { ... } } }
  if (parsed.mcpServers) {
    const configs = [];
    for (const [name, serverDef] of Object.entries(parsed.mcpServers)) {
      configs.push({
        server_name: name,
        command: serverDef.command || null,
        args: serverDef.args || null,
        env: serverDef.env || null,
        transport: serverDef.command ? "stdio" : (serverDef.url ? "sse" : null),
        server_url: serverDef.url || null,
        tools: serverDef.tools || null,
      });
    }
    return configs;
  }

  // Single server config object
  if (parsed.server_name || parsed.tools || parsed.command) {
    return parsed;
  }

  throw new Error("Unrecognized MCP config format. Expected Ferrok ScanRequest, Claude Desktop format, or a server config object.");
}

// ---------------------------------------------------------------------------
// Severity ordering for threshold comparison
// ---------------------------------------------------------------------------

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0, none: -1 };

function severityMeetsThreshold(severity, threshold) {
  return (SEVERITY_ORDER[severity] || 0) >= (SEVERITY_ORDER[threshold] || 0);
}

// ---------------------------------------------------------------------------
// Summary rendering
// ---------------------------------------------------------------------------

function renderSummary(results, configs) {
  const lines = [];
  lines.push("# ⚡ Ferrok MCP Security Scan Results\n");

  for (const result of results) {
    const { response, configName } = result;
    const s = response.summary;

    lines.push(`## ${configName}\n`);
    lines.push(`| Metric | Value |`);
    lines.push(`|--------|-------|`);
    lines.push(`| **Score** | ${s.overall_score}/100 (${s.grade}) |`);
    lines.push(`| **Status** | ${s.pass_fail === "PASS" ? "✅ PASS" : "❌ FAIL"} |`);
    lines.push(`| **Findings** | ${s.total_findings} total |`);
    lines.push(`| Critical | ${s.critical_count} |`);
    lines.push(`| High | ${s.high_count} |`);
    lines.push(`| Medium | ${s.medium_count} |`);
    lines.push(`| Low | ${s.low_count} |`);
    lines.push("");

    if (response.findings && response.findings.length > 0) {
      lines.push("### Findings\n");
      lines.push("| ID | Severity | Title | OWASP | Tool |");
      lines.push("|----|----------|-------|-------|------|");
      for (const f of response.findings) {
        const sev = f.severity === "critical" ? "🔴" : f.severity === "high" ? "🟠" : f.severity === "medium" ? "🟡" : "🔵";
        lines.push(`| ${f.id} | ${sev} ${f.severity} | ${f.title} | ${f.owasp_category} | ${f.affected_tool || "—"} |`);
      }
      lines.push("");
    }

    if (response.tools_analyzed && response.tools_analyzed.length > 0) {
      lines.push("### Tools Analyzed\n");
      lines.push("| Tool | Risk Score | Findings | Flags |");
      lines.push("|------|-----------|----------|-------|");
      for (const t of response.tools_analyzed) {
        lines.push(`| ${t.name} | ${t.risk_score}/100 | ${t.finding_count} | ${(t.flags || []).join(", ") || "—"} |`);
      }
      lines.push("");
    }
  }

  lines.push(`\n---\n*Scanned by [Ferrok](https://ferrok.dev) — MCP Security Scanner*`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function run() {
  info("⚡ Ferrok MCP Security Scan");
  info("   https://ferrok.dev\n");

  // Read inputs
  const apiKey = getInput("api-key", true);
  const configPath = getInput("config-path");
  const configJson = getInput("config-json");
  const severityThreshold = getInput("severity-threshold") || "high";
  const failOnFindings = getInput("fail-on-findings") !== "false";
  const apiUrl = getInput("api-url") || "https://api.ferrok.dev";
  const includeRecommendations = getInput("include-recommendations") !== "false";

  if (!configPath && !configJson) {
    setFailed("Either 'config-path' or 'config-json' must be provided.");
    return;
  }

  // Collect configs to scan
  const configsToScan = [];

  if (configJson) {
    try {
      const parsed = parseMCPConfig(configJson);
      if (Array.isArray(parsed)) {
        parsed.forEach((c, i) => configsToScan.push({ config: c, name: c.server_name || `inline-${i + 1}` }));
      } else {
        configsToScan.push({ config: parsed, name: parsed.server_name || "inline-config" });
      }
    } catch (err) {
      setFailed(`Failed to parse config-json: ${err.message}`);
      return;
    }
  }

  if (configPath) {
    const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
    const files = globFiles(configPath, workspace);
    if (files.length === 0) {
      setFailed(`No config files found matching '${configPath}'.`);
      return;
    }
    for (const file of files) {
      try {
        const raw = fs.readFileSync(file, "utf-8");
        const parsed = parseMCPConfig(raw);
        const basename = path.basename(file, ".json");
        if (Array.isArray(parsed)) {
          parsed.forEach((c, i) => configsToScan.push({ config: c, name: c.server_name || `${basename}-${i + 1}` }));
        } else {
          configsToScan.push({ config: parsed, name: parsed.server_name || basename });
        }
      } catch (err) {
        setFailed(`Failed to parse ${file}: ${err.message}`);
        return;
      }
    }
  }

  info(`Found ${configsToScan.length} MCP server config(s) to scan.\n`);

  // Run scans
  const results = [];
  let worstScore = 100;
  let totalFindings = 0;
  let totalCritical = 0;
  let totalHigh = 0;
  let totalMedium = 0;
  let totalLow = 0;
  let overallPassFail = "PASS";
  let lastScanId = "";

  for (const { config, name } of configsToScan) {
    startGroup(`Scanning: ${name}`);

    const payload = JSON.stringify({
      config: config,
      include_recommendations: includeRecommendations,
    });

    try {
      const res = await request(`${apiUrl}/v1/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
          "User-Agent": "ferrok-scan-github-action/1.0",
        },
      }, payload);

      if (res.status === 429) {
        setFailed("Ferrok API rate limit exceeded. Upgrade your plan at https://ferrok.dev");
        endGroup();
        return;
      }

      if (res.status === 401) {
        setFailed("Invalid Ferrok API key. Check your FERROK_API_KEY secret.");
        endGroup();
        return;
      }

      if (res.status !== 200) {
        setFailed(`Ferrok API returned HTTP ${res.status}: ${res.body}`);
        endGroup();
        return;
      }

      const response = JSON.parse(res.body);
      results.push({ response, configName: name });

      const s = response.summary;
      info(`  Score: ${s.overall_score}/100 (${s.grade})`);
      info(`  Findings: ${s.total_findings} (${s.critical_count} critical, ${s.high_count} high, ${s.medium_count} medium, ${s.low_count} low)`);
      info(`  Status: ${s.pass_fail}`);

      worstScore = Math.min(worstScore, s.overall_score);
      totalFindings += s.total_findings;
      totalCritical += s.critical_count;
      totalHigh += s.high_count;
      totalMedium += s.medium_count;
      totalLow += s.low_count;
      if (s.pass_fail === "FAIL") overallPassFail = "FAIL";
      lastScanId = response.scan_id || lastScanId;

    } catch (err) {
      setFailed(`Scan failed for ${name}: ${err.message}`);
      endGroup();
      return;
    }

    endGroup();
  }

  // Write JSON report
  const reportPath = path.join(process.env.GITHUB_WORKSPACE || process.cwd(), "ferrok-report.json");
  fs.writeFileSync(reportPath, JSON.stringify(results.map(r => r.response), null, 2));
  info(`\nFull report saved to: ferrok-report.json`);

  // Determine overall grade
  const gradeMap = [
    [95, "A+"], [90, "A"], [85, "A-"], [80, "B+"], [75, "B"], [70, "B-"],
    [65, "C+"], [60, "C"], [55, "C-"], [50, "D+"], [45, "D"], [40, "D-"],
  ];
  let overallGrade = "F";
  for (const [threshold, grade] of gradeMap) {
    if (worstScore >= threshold) { overallGrade = grade; break; }
  }

  // Set outputs
  setOutput("score", worstScore);
  setOutput("grade", overallGrade);
  setOutput("total-findings", totalFindings);
  setOutput("critical-count", totalCritical);
  setOutput("high-count", totalHigh);
  setOutput("medium-count", totalMedium);
  setOutput("low-count", totalLow);
  setOutput("pass-fail", overallPassFail);
  setOutput("report-json", reportPath);
  setOutput("scan-id", lastScanId);

  // Write GitHub Actions job summary
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    const summary = renderSummary(results, configsToScan);
    fs.appendFileSync(summaryPath, summary);
    info("Scan summary written to job summary.");
  }

  // Check threshold
  info(`\n${"=".repeat(50)}`);
  info(`Overall Score: ${worstScore}/100 (${overallGrade})`);
  info(`Total Findings: ${totalFindings}`);
  info(`Severity Threshold: ${severityThreshold}`);
  info(`${"=".repeat(50)}\n`);

  if (failOnFindings && severityThreshold !== "none") {
    let shouldFail = false;
    if (severityMeetsThreshold("critical", severityThreshold) && totalCritical > 0) shouldFail = true;
    if (severityMeetsThreshold("high", severityThreshold) && totalHigh > 0) shouldFail = true;
    if (severityMeetsThreshold("medium", severityThreshold) && totalMedium > 0) shouldFail = true;
    if (severityMeetsThreshold("low", severityThreshold) && totalLow > 0) shouldFail = true;

    // More precise: fail only if findings AT or ABOVE the threshold exist
    shouldFail = false;
    if (severityThreshold === "critical" && totalCritical > 0) shouldFail = true;
    if (severityThreshold === "high" && (totalCritical > 0 || totalHigh > 0)) shouldFail = true;
    if (severityThreshold === "medium" && (totalCritical > 0 || totalHigh > 0 || totalMedium > 0)) shouldFail = true;
    if (severityThreshold === "low" && (totalCritical > 0 || totalHigh > 0 || totalMedium > 0 || totalLow > 0)) shouldFail = true;

    if (shouldFail) {
      setFailed(`Ferrok scan found findings at or above '${severityThreshold}' severity. Score: ${worstScore}/100 (${overallGrade}).`);
    } else {
      info("✅ Ferrok scan passed! No findings at or above the severity threshold.");
    }
  } else {
    info("✅ Scan complete (fail-on-findings disabled or threshold set to none).");
  }
}

run().catch((err) => {
  setFailed(`Unexpected error: ${err.message}`);
});
