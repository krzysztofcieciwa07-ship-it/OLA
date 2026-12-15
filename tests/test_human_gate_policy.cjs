"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const policy = require("../.github/scripts/human-gate-policy.cjs");

const SHA = "a".repeat(40);
const AUTHOR = "task-author";
const REVIEWER = "independent-reviewer";
const paths = ["app/approval.py", ".github/workflows/release.yml"];
const codeowners = [
  "* @task-author @independent-reviewer",
  "/.github/ @task-author @independent-reviewer",
  "/app/ @task-author @independent-reviewer",
].join("\n");
const approved = [{
  user: { login: REVIEWER },
  state: "APPROVED",
  commit_id: SHA,
  submitted_at: "2026-11-22T10:00:00Z",
}];

function input(overrides = {}) {
  return {
    pullRequest: {
      state: "open",
      draft: false,
      body: "Human Gate Task: #292",
      user: { login: AUTHOR },
      head: { sha: SHA },
    },
    pullRequestLabels: ["security"],
    files: paths,
    issues: {
      292: { state: "open", labels: [{ name: "P0" }, { name: "security" }] },
    },
    codeowners,
    reviews: approved,
    permissions: { [REVIEWER]: "write" },
    reviewThreads: [{ isResolved: true }],
    ...overrides,
  };
}

test("linked high-risk task cannot be downgraded by low-risk PR labels or paths", () => {
  const result = policy.evaluateHumanGate(input({
    pullRequestLabels: ["documentation"],
    files: ["README.md"],
    reviews: [],
  }));
  assert.equal(result.status, "BLOCKED");
  assert.equal(
    result.reason,
    "NO_CURRENT_HEAD_APPROVAL_FROM_INDEPENDENT_WRITE_ENABLED_CODEOWNER",
  );
});

test("unlinked low-risk PR remains outside Human Gate", () => {
  const result = policy.evaluateHumanGate(input({
    pullRequest: { ...input().pullRequest, body: "No task reference" },
    pullRequestLabels: ["documentation"],
    files: ["README.md"],
    issues: {},
  }));
  assert.equal(result.status, "NOT_APPLICABLE");
});

test("high-risk PR requires an explicit existing task issue", () => {
  const result = policy.evaluateHumanGate(input({
    pullRequest: { ...input().pullRequest, body: "No task reference" },
  }));
  assert.equal(result.status, "BLOCKED");
  assert.equal(result.reason, "HUMAN_GATE_TASK_ISSUE_REFERENCE_MISSING");
});

test("closed or absent task issue blocks", () => {
  const result = policy.evaluateHumanGate(input({ issues: {} }));
  assert.equal(result.reason, "TASK_ISSUE_MISSING_OR_CLOSED");
});

test("task issue without a high-risk label blocks", () => {
  const result = policy.evaluateHumanGate(input({
    issues: { 292: { state: "open", labels: [{ name: "documentation" }] } },
  }));
  assert.equal(result.reason, "TASK_ISSUE_NOT_MARKED_HIGH_RISK");
});

test("draft PR cannot receive Human Gate approval", () => {
  const result = policy.evaluateHumanGate(input({
    pullRequest: { ...input().pullRequest, draft: true },
  }));
  assert.equal(result.reason, "PR_IS_DRAFT");
});

test("author self-approval is not counted", () => {
  const result = policy.evaluateHumanGate(input({
    reviews: [{
      user: { login: AUTHOR }, state: "APPROVED", commit_id: SHA,
      submitted_at: "2026-11-22T10:00:00Z",
    }],
    permissions: { [AUTHOR]: "admin" },
  }));
  assert.equal(result.reason, "NO_CURRENT_HEAD_APPROVAL_FROM_INDEPENDENT_WRITE_ENABLED_CODEOWNER");
});

test("read-only reviewer cannot approve Human Gate", () => {
  const result = policy.evaluateHumanGate(input({
    permissions: { [REVIEWER]: "read" },
  }));
  assert.equal(result.reason, "NO_CURRENT_HEAD_APPROVAL_FROM_INDEPENDENT_WRITE_ENABLED_CODEOWNER");
});

test("stale approval for a previous HEAD is rejected", () => {
  const result = policy.evaluateHumanGate(input({
    reviews: [{ ...approved[0], commit_id: "b".repeat(40) }],
  }));
  assert.equal(result.reason, "NO_CURRENT_HEAD_APPROVAL_FROM_INDEPENDENT_WRITE_ENABLED_CODEOWNER");
});

test("newer CHANGES_REQUESTED supersedes an older approval", () => {
  const result = policy.evaluateHumanGate(input({
    reviews: [
      ...approved,
      {
        user: { login: REVIEWER }, state: "CHANGES_REQUESTED", commit_id: SHA,
        submitted_at: "2026-11-22T11:00:00Z",
      },
    ],
  }));
  assert.equal(result.reason, "NO_CURRENT_HEAD_APPROVAL_FROM_INDEPENDENT_WRITE_ENABLED_CODEOWNER");
});

test("CODEOWNER must cover every changed high-risk path", () => {
  const result = policy.evaluateHumanGate(input({
    files: ["scripts/release.py"],
    codeowners: "* @task-author\n/app/ @task-author @independent-reviewer\n/.github/ @task-author @independent-reviewer",
  }));
  assert.equal(result.reason, "NO_INDEPENDENT_CODEOWNER_FOR_PATH");
});

test("unresolved review threads block", () => {
  const result = policy.evaluateHumanGate(input({
    reviewThreads: [{ isResolved: false }],
  }));
  assert.equal(result.reason, "UNRESOLVED_REVIEW_THREADS");
});

test("current-head write-enabled independent CODEOWNER approval passes", () => {
  const result = policy.evaluateHumanGate(input());
  assert.equal(result.status, "APPROVED");
  assert.equal(result.headSha, SHA);
  assert.deepEqual(result.approvers, [REVIEWER]);
});

test("unknown or empty CODEOWNERS fails closed", () => {
  const result = policy.evaluateHumanGate(input({ codeowners: "" }));
  assert.equal(result.reason, "CODEOWNERS_MISSING_OR_EMPTY");
});

test("Human Gate workflow requires the dedicated governance token and trusted environment", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const source = fs.readFileSync(
    path.join(__dirname, "../.github/workflows/human-gate-approval.yml"),
    "utf8",
  );
  assert.match(source, /environment:\s*human-gate-governance/);
  assert.match(source, /HUMAN_GATE_GOVERNANCE_TOKEN:\s*\$\{\{\s*secrets\.HUMAN_GATE_GOVERNANCE_TOKEN\s*\}\}/);
  assert.match(source, /github-token:\s*\$\{\{\s*secrets\.HUMAN_GATE_GOVERNANCE_TOKEN\s*\}\}/);
  assert.match(source, /HUMAN_GATE_GOVERNANCE_TOKEN_MISSING/);
  assert.doesNotMatch(source, /github-token:\s*\$\{\{\s*github\.token\s*\}\}/);
  assert.equal(source.includes("\\${{"), false);
});


test("workflow resolves an explicit task before considering NOT_APPLICABLE", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const source = fs.readFileSync(
    path.join(__dirname, "../.github/workflows/human-gate-approval.yml"),
    "utf8",
  );
  assert.match(source, /const taskIssueNumber = expectedIssueNumber \|\| policy\.extractTaskIssue/);
  assert.match(source, /if \(!taskIssueNumber && !prHighRisk\)/);
  assert.doesNotMatch(source, /if \(!policy\.isHighRisk\(labels, files\.map/);
});

test("Human Gate policy re-evaluates closed Issues and inline review-comment changes", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const source = fs.readFileSync(
    path.join(__dirname, "../.github/workflows/human-gate-approval.yml"),
    "utf8",
  );
  const lines = source.split(String.fromCharCode(10));
  const assertEvent = (name, expectedTypes) => {
    const index = lines.indexOf("  " + name + ":");
    assert.notEqual(index, -1, name + " trigger missing");
    assert.equal(lines[index + 1].trim(), "types: [" + expectedTypes + "]");
  };
  assertEvent("pull_request_review", "submitted, edited, dismissed");
  assertEvent("pull_request_review_comment", "created, edited, deleted");
  assertEvent("issues", "opened, edited, closed, reopened, labeled, unlabeled");
  assert.equal(source.includes("pull_request_review_thread:"), false);
});

test("Human Gate policy unit tests run on every PR to main and every main push", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const source = fs.readFileSync(
    path.join(__dirname, "../.github/workflows/human-gate-policy-unit.yml"),
    "utf8",
  );
  const lines = source.split(String.fromCharCode(10));
  const onIndex = lines.indexOf("on:");
  const pullRequestIndex = lines.indexOf("  pull_request:", onIndex);
  const pushIndex = lines.indexOf("  push:", onIndex);
  assert.notEqual(onIndex, -1);
  assert.ok(pushIndex > pullRequestIndex);
  const pullRequestBranches = lines
    .slice(pullRequestIndex + 1, pushIndex)
    .map(line => line.trim())
    .filter(Boolean);
  assert.deepEqual(pullRequestBranches, [
    "branches:",
    "- main",
    "- feature/signed-report-release-v1b-20261207",
  ]);
  assert.equal(lines[pushIndex + 1].trim(), "branches: [main]");
  assert.equal(lines.some(line => line.trim() === "paths:"), false);
});

test("trusted CODEOWNERS assigns a second write-enabled owner to every protected source path", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const source = fs.readFileSync(path.join(__dirname, "../.github/CODEOWNERS"), "utf8");
  const rules = policy.parseCodeowners(source);
  for (const filename of [".github/workflows/release.yml", "scripts/release.py", "app/main.py"]) {
    const owners = [...policy.ownersForPath(filename, rules)].sort();
    assert.deepEqual(owners, ["krzys167-crypto", "krzysztofcieciwa07-ship-it"]);
  }
});
