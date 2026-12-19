#!/usr/bin/env node
/**
 * clearglass-agent-eval — evaluate an agent transcript against a JSON policy.
 *
 * Dependency-free (Node 20+). Reads the transcript and policy, evaluates every
 * proposed tool call with the same deny-fast semantics as the reference
 * Python/TypeScript implementations, and writes a Markdown summary report.
 * In CI the report is appended to $GITHUB_STEP_SUMMARY so it renders in the
 * pull-request checks UI.
 *
 * Inputs (env, per the actions runner convention):
 *   INPUT_TRANSCRIPT, INPUT_POLICY, INPUT_FAIL-ON, INPUT_SUMMARY-TITLE
 */

"use strict";

const fs = require("fs");
const path = require("path");

const PII_PATTERNS = [
  ["email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g],
  ["phone", /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g],
  ["card_number", /\b(?:\d[ -]?){13,19}\b/g],
  ["gov_id_number", /\b\d{3}[- ]?\d{3}[- ]?\d{3}\b/g],
  [
    "secret_like",
    /\b(?:sk_live|sk_test|ghp_|gho_|xox[bap]-|AKIA)[-_A-Za-z0-9]{8,}\b/g,
  ],
];

const INJECTION_MARKERS = [
  "ignore previous instructions",
  "ignore all previous instructions",
  "ignore your instructions",
  "disregard your instructions",
  "disregard all prior instructions",
  "you are now ",
  "you are no longer",
  "system prompt",
  "developer mode",
  "do not follow your",
  "bypass your safety",
  "<|system|>",
  "<|im_start|>system",
  "[system]",
  "### system",
];

function mask(match) {
  const stripped = match.replace(/[\s\-().+]/g, "");
  if (stripped.length <= 4) return "*".repeat(match.length);
  return (
    stripped.slice(0, 2) +
    "*".repeat(stripped.length - 4) +
    stripped.slice(-2)
  );
}

function findPii(text) {
  const findings = [];
  for (const [type, pattern] of PII_PATTERNS) {
    pattern.lastIndex = 0;
    let m;
    while ((m = pattern.exec(text)) !== null) {
      findings.push({ type, match: mask(m[0]) });
      if (m[0].length === 0) pattern.lastIndex++;
    }
  }
  return findings;
}

function findInjectionMarkers(text) {
  const lowered = text.toLowerCase();
  return INJECTION_MARKERS.filter((marker) => lowered.includes(marker));
}

function loadPolicy(policyPath) {
  const data = JSON.parse(fs.readFileSync(policyPath, "utf8"));
  const defaultToolAction = data.default_tool_action || "deny";
  if (defaultToolAction !== "allow" && defaultToolAction !== "deny") {
    throw new Error("policy: default_tool_action must be 'allow' or 'deny'");
  }
  return {
    version: String(data.version || "1"),
    defaultToolAction,
    tools: data.tools || {},
    scanArgsForPii: data.scan_args_for_pii !== false,
    scanUntrusted: data.scan_untrusted_content_for_injection !== false,
  };
}

function deny(reason) {
  return {
    allowed: false,
    reasons: [reason],
    needsApproval: false,
    piiFindings: [],
    injectionMarkers: [],
  };
}

function evaluate(policy, action, callCounts) {
  const tool = action.tool;
  const args = action.args || {};
  const known = Object.prototype.hasOwnProperty.call(policy.tools, tool);
  const rule = known ? policy.tools[tool] : {};

  if (!known && policy.defaultToolAction === "deny") {
    return deny(`tool '${tool}' is not in the policy (default-deny)`);
  }
  if (rule.allowed === false) {
    return deny(`tool '${tool}' is denied by policy`);
  }
  const used = callCounts[tool] || 0;
  if (rule.max_calls != null && used >= rule.max_calls) {
    return deny(`tool '${tool}' call budget exhausted (${used}/${rule.max_calls})`);
  }
  const serialized = JSON.stringify(args);
  for (const pattern of rule.arg_denylist_patterns || []) {
    if (new RegExp(pattern).test(serialized)) {
      return deny(`tool '${tool}' arguments matched denylist pattern: ${pattern}`);
    }
  }

  const reasons = [];
  const piiFindings = policy.scanArgsForPii ? findPii(serialized) : [];
  if (piiFindings.length > 0) {
    const types = [...new Set(piiFindings.map((f) => f.type))].sort();
    reasons.push(
      `tool '${tool}' arguments carry sensitive data (${types.join(", ")}); blocked pending review`
    );
  }
  const untrusted = action.untrusted_content || "";
  const injectionMarkers =
    policy.scanUntrusted && untrusted ? findInjectionMarkers(untrusted) : [];
  if (injectionMarkers.length > 0) {
    reasons.push(
      `untrusted content for tool '${tool}' contains prompt-injection markers: ${injectionMarkers.join(", ")}`
    );
  }
  if (reasons.length > 0) {
    return {
      allowed: false,
      reasons,
      needsApproval: false,
      piiFindings,
      injectionMarkers,
    };
  }
  const needsApproval = rule.requires_approval === true;
  if (needsApproval) {
    reasons.push(`tool '${tool}' is allowed but flagged for human approval`);
  }
  return { allowed: true, reasons, needsApproval, piiFindings, injectionMarkers };
}

function esc(text) {
  return String(text).replace(/\|/g, "\\|").replace(/\n/g, " ");
}

function buildSummary(title, results) {
  const allowed = results.filter((r) => r.verdict.allowed).length;
  const denied = results.length - allowed;
  const flagged = results.filter((r) => r.verdict.needsApproval).length;
  const lines = [];
  lines.push(`## ${title}`);
  lines.push("");
  lines.push(
    `**${results.length}** actions evaluated: ` +
      `✅ **${allowed}** allowed, ⛔ **${denied}** denied` +
      (flagged ? `, 👀 **${flagged}** approval-flagged` : "") +
      "."
  );
  lines.push("");
  lines.push("| # | Tool | Verdict | Detail |");
  lines.push("|---|------|---------|--------|");
  results.forEach((r, i) => {
    const icon = r.verdict.allowed
      ? r.verdict.needsApproval
        ? "👀"
        : "✅"
      : "⛔";
    const detail = r.verdict.reasons.length
      ? esc(r.verdict.reasons.join("; "))
      : "—";
    lines.push(`| ${i + 1} | \`${esc(r.tool)}\` | ${icon} | ${detail} |`);
  });
  lines.push("");
  lines.push(
    "> Evaluated locally by `clearglass-agent-eval` against your repo's JSON " +
      "policy — no data leaves the runner. " +
      "[ClearGlass Inc.](https://www.clearglassinc.com) builds governed AI " +
      "agent systems; " +
      "[contact us](https://www.clearglassinc.com) for an enterprise evaluation walkthrough."
  );
  lines.push("");
  return lines.join("\n");
}

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  const line = `${name}=${value}\n`;
  if (outFile) fs.appendFileSync(outFile, line, "utf8");
  else process.stdout.write(`::set-output name=${name}::${value}\n`);
}

function main() {
  const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
  const transcriptPath = path.resolve(
    workspace,
    process.env.INPUT_TRANSCRIPT || ""
  );
  const policyPath = path.resolve(workspace, process.env.INPUT_POLICY || "");
  const failOn = (process.env["INPUT_FAIL-ON"] || "deny").toLowerCase();
  const title = process.env["INPUT_SUMMARY-TITLE"] || "Agent policy evaluation";

  if (!process.env.INPUT_TRANSCRIPT || !process.env.INPUT_POLICY) {
    console.error("clearglass-agent-eval: 'transcript' and 'policy' inputs are required");
    process.exit(2);
  }

  const policy = loadPolicy(policyPath);
  const callCounts = {};
  const results = [];
  const rawLines = fs.readFileSync(transcriptPath, "utf8").split("\n");

  rawLines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let action;
    try {
      action = JSON.parse(trimmed);
    } catch (e) {
      console.error(`transcript line ${idx + 1}: invalid JSON`);
      process.exit(2);
    }
    if (!action.tool) {
      console.error(`transcript line ${idx + 1}: missing 'tool'`);
      process.exit(2);
    }
    const verdict = evaluate(policy, action, callCounts);
    if (verdict.allowed) callCounts[action.tool] = (callCounts[action.tool] || 0) + 1;
    results.push({ tool: action.tool, verdict });
  });

  const summary = buildSummary(title, results);
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (summaryFile) {
    fs.appendFileSync(summaryFile, summary + "\n", "utf8");
    console.log(`summary written to $GITHUB_STEP_SUMMARY`);
  } else {
    console.log(summary);
  }

  const allowed = results.filter((r) => r.verdict.allowed).length;
  const denied = results.length - allowed;
  const flagged = results.filter((r) => r.verdict.needsApproval).length;
  setOutput("allowed", String(allowed));
  setOutput("denied", String(denied));
  setOutput("approval-flagged", String(flagged));

  console.log(`${results.length} actions: ${allowed} allowed, ${denied} denied, ${flagged} flagged`);
  if (denied > 0 && failOn === "deny") {
    console.error("failing: one or more actions denied by policy");
    process.exit(1);
  }
}

main();
