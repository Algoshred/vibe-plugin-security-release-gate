/**
 * ReleaseGateProvider — agent-local policy evaluator for the
 * `promote.prod` lifecycle stage.
 *
 * The meta plugin's `SecurityManager` enriches the scan input for
 * `promote.prod` runs with the upstream scan's findings, summary, and run
 * metadata (read from encrypted agent storage). This provider evaluates a
 * small, deterministic Rego-equivalent policy in TypeScript and returns a
 * NormalizedFinding[] for any deny reason.
 *
 * Rules evaluated (mirror the Rego in vibecontrols-specs/security/stage-10-promote-prod.md):
 *   - DENY if no upstream scan run ID is recorded or the upstream scan run
 *     cannot be resolved (missing summary or upstreamRunFound === false).
 *   - DENY if the upstream scan did not succeed, belongs to a different
 *     vibe or commit, or ran in an unexpected stage.
 *   - DENY if any upstream finding is severity "critical" and status "open".
 *   - DENY if input.config.requireSignedArtifact is true and config.signature is missing.
 *   - DENY if input.config.maxHighOpen is set and high+open count exceeds it.
 *   - ALLOW otherwise.
 *
 * Deny reasons map 1:1 to NormalizedFinding entries with category "policy"
 * + severity "high", so the standard findings UI surfaces them naturally.
 */
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import * as path from "node:path";

import type { HostServices } from "@vibecontrols/plugin-sdk/contract";
import { normalizeOpaDecision } from "@vibecontrols/vibe-plugin-security/normalizer";
import type {
  NormalizedFinding,
  ScanEvidenceArtifact,
  SecurityProvider,
  SecurityProviderMetadata,
  SecurityScanInput,
  SecurityScanResult,
  SecurityScanSummary,
  SecurityStage,
} from "@vibecontrols/vibe-plugin-security/types";

const POLICY_VERSION = 3;
const POLICY_ID = "vibecontrols.security.release";
const DEFAULT_UPSTREAM_STAGE = "build";

interface UpstreamFindingInput {
  fingerprint: string;
  ruleId: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  status: string;
  cve?: string;
  packageName?: string;
}

interface ReleaseGateConfig {
  upstreamScanRunId?: string;
  upstreamRunFound?: boolean;
  upstreamRunStatus?: string;
  upstreamRunVibeId?: string;
  upstreamRunCommit?: string;
  upstreamRunStage?: string;
  expectedUpstreamStage?: string;
  upstreamFindings?: UpstreamFindingInput[];
  upstreamSummary?: SecurityScanSummary;
  requireSignedArtifact?: boolean;
  signature?: { verified?: boolean };
  maxHighOpen?: number;
}

interface PolicyDecision {
  allow: boolean;
  denyReasons: string[];
  evaluatedAt: string;
  policyVersion: number;
  policyId: string;
  input: {
    summary: SecurityScanSummary | null;
    openCriticalCount: number;
    openHighCount: number;
    upstreamScanRunId?: string;
    upstreamRunStatus?: string;
    upstreamRunStage?: string;
  };
}

export class ReleaseGateProvider implements SecurityProvider {
  readonly name = "opa-release-gate";
  readonly stage: SecurityStage = "promote.prod";
  readonly toolVersion = `agent-local-policy@${POLICY_ID}/v${POLICY_VERSION}`;

  async init(_host: HostServices): Promise<void> {
    // The release gate is stateless; it needs nothing from the host.
  }

  async ensureToolInstalled(): Promise<void> {
    // Pure-JS provider — no external binary to install.
  }

  async run(input: SecurityScanInput): Promise<SecurityScanResult> {
    const startedAt = Date.now();
    const cfg = (input.config ?? {}) as ReleaseGateConfig;

    input.onProgress?.({ pct: 10, message: "Loading upstream scan data" });

    const upstreamFindings = cfg.upstreamFindings ?? [];

    input.onProgress?.({ pct: 40, message: "Evaluating release gate policy" });

    const decision = evaluatePolicy(upstreamFindings, cfg.upstreamSummary, cfg, input);

    input.onProgress?.({ pct: 70, message: "Building deny[] -> findings" });

    // Normalize deny reasons via the meta plugin's OPA normalizer so the
    // findings table renders them identically to a real OPA decision.
    const opaResultDoc = JSON.stringify({
      result: {
        allow: decision.allow,
        deny: decision.denyReasons,
      },
    });
    const findings: NormalizedFinding[] = normalizeOpaDecision(opaResultDoc, this.name);

    // Persist the full decision JSON as evidence.
    const evidencePath = path.join(input.workdir, "opa-decision.json");
    const evidenceJson = JSON.stringify(decision, null, 2);
    await fs.writeFile(evidencePath, evidenceJson, "utf-8");
    const stat = await fs.stat(evidencePath);
    const sha256 = createHash("sha256").update(evidenceJson).digest("hex");

    const evidence: ScanEvidenceArtifact[] = [
      {
        type: "opa-decision",
        localPath: evidencePath,
        sha256,
        sizeBytes: stat.size,
      },
    ];

    input.onProgress?.({ pct: 100, message: "Release gate evaluated" });

    return {
      runId: input.runId,
      status: "succeeded",
      findings,
      evidence,
      durationMs: Date.now() - startedAt,
      summary: summarize(findings),
    };
  }

  async cancel(_runId: string): Promise<void> {
    // No subprocess — nothing to cancel.
  }

  metadata(): SecurityProviderMetadata {
    return {
      stage: this.stage,
      supportedProfiles: ["backend", "frontend", "cli", "sdk", "mcp", "mobile", "container", "iac"],
      toolVersion: this.toolVersion,
      description: "Agent-local release-gate policy for the promote.prod stage. No backend.",
    };
  }
}

function isValidSummary(summary: SecurityScanSummary | undefined): summary is SecurityScanSummary {
  if (!summary || typeof summary !== "object") return false;
  return (
    typeof summary.critical === "number" &&
    typeof summary.high === "number" &&
    typeof summary.medium === "number" &&
    typeof summary.low === "number" &&
    typeof summary.info === "number"
  );
}

function evaluatePolicy(
  upstreamFindings: UpstreamFindingInput[],
  summary: SecurityScanSummary | undefined,
  cfg: ReleaseGateConfig,
  input: Pick<SecurityScanInput, "vibeId" | "commit">,
): PolicyDecision {
  const denyReasons: string[] = [];

  const openCriticals = upstreamFindings.filter(
    (f) => f.severity === "critical" && f.status === "open",
  );
  const openHighs = upstreamFindings.filter((f) => f.severity === "high" && f.status === "open");

  if (!cfg.upstreamScanRunId || cfg.upstreamScanRunId.trim().length === 0) {
    denyReasons.push("No upstream scan recorded — build stage must run before promote.prod");
  } else if (cfg.upstreamRunFound === false || !isValidSummary(summary)) {
    denyReasons.push(
      `Upstream scan '${cfg.upstreamScanRunId}' not found or missing summary — build stage must complete before promote.prod`,
    );
  } else {
    if (cfg.upstreamRunStatus !== undefined && cfg.upstreamRunStatus !== "succeeded") {
      denyReasons.push(
        `Upstream scan '${cfg.upstreamScanRunId}' did not succeed (status: ${cfg.upstreamRunStatus})`,
      );
    }
    if (cfg.upstreamRunVibeId !== undefined && cfg.upstreamRunVibeId !== input.vibeId) {
      denyReasons.push(
        `Upstream scan '${cfg.upstreamScanRunId}' vibe mismatch (${cfg.upstreamRunVibeId} != ${input.vibeId})`,
      );
    }
    if (cfg.upstreamRunCommit !== undefined && cfg.upstreamRunCommit !== input.commit) {
      denyReasons.push(
        `Upstream scan '${cfg.upstreamScanRunId}' commit mismatch (${cfg.upstreamRunCommit} != ${input.commit})`,
      );
    }
    if (cfg.upstreamRunStage !== undefined) {
      const expectedStage = cfg.expectedUpstreamStage ?? DEFAULT_UPSTREAM_STAGE;
      if (cfg.upstreamRunStage === "promote.prod" || cfg.upstreamRunStage !== expectedStage) {
        denyReasons.push(
          `Upstream scan '${cfg.upstreamScanRunId}' stage mismatch (${cfg.upstreamRunStage} != ${expectedStage})`,
        );
      }
    }
  }

  if (openCriticals.length > 0) {
    denyReasons.push(
      `${openCriticals.length} critical finding(s) open: ${openCriticals
        .slice(0, 3)
        .map((f) => f.ruleId)
        .join(", ")}${openCriticals.length > 3 ? "..." : ""}`,
    );
  }

  if (cfg.requireSignedArtifact && !cfg.signature?.verified) {
    denyReasons.push("Required signature is missing or not verified");
  }

  if (typeof cfg.maxHighOpen === "number" && openHighs.length > cfg.maxHighOpen) {
    denyReasons.push(
      `${openHighs.length} open high-severity finding(s) exceeds maxHighOpen=${cfg.maxHighOpen}`,
    );
  }

  return {
    allow: denyReasons.length === 0,
    denyReasons,
    evaluatedAt: new Date().toISOString(),
    policyVersion: POLICY_VERSION,
    policyId: POLICY_ID,
    input: {
      summary: isValidSummary(summary) ? summary : null,
      openCriticalCount: openCriticals.length,
      openHighCount: openHighs.length,
      upstreamScanRunId: cfg.upstreamScanRunId,
      upstreamRunStatus: cfg.upstreamRunStatus,
      upstreamRunStage: cfg.upstreamRunStage,
    },
  };
}

function summarize(findings: NormalizedFinding[]): SecurityScanSummary {
  const s: SecurityScanSummary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) s[f.severity]++;
  return s;
}
