# @vibecontrols/vibe-plugin-security-release-gate

Agent-local release gate for the `promote.prod` lifecycle stage in [VibeControls](https://vibecontrols.com). Evaluates a deterministic Rego-equivalent promotion policy in TypeScript inside the agent process without shelling out or calling a remote OPA sidecar.

Registers as a `security.release` provider (name `opa-release-gate`) with the [`@vibecontrols/vibe-plugin-security`](https://www.npmjs.com/package/@vibecontrols/vibe-plugin-security) meta plugin.

## Trust boundaries & upstream validation

Before invoking this provider for `promote.prod`, `SecurityManager` enriches `input.config` with the referenced upstream scan run (`upstreamScanRunId`) and its findings from encrypted agent storage (`StorageProvider`).

The local policy evaluator enforces fail-closed promotion checks:

- **Upstream run presence**: rejects promotion if `upstreamScanRunId` is omitted, cannot be found (`upstreamRunFound === false`), or lacks a valid `upstreamSummary` (missing upstream records are never replaced with zero counts).
- **Upstream run binding**: when run metadata is provided, requires `upstreamRunStatus === "succeeded"`, matching `vibeId`, matching `commit`, and matching upstream stage (defaults to `build`, never `promote.prod`).
- **Severity & artifact thresholds**: denies promotion on any open `critical` finding, when `openHighCount > maxHighOpen` (if configured), or when `requireSignedArtifact` is enabled without a verified signature.

## Provider output

- `NormalizedFinding[]` — one row per `deny[]` entry with `category: "policy"` and severity `high`.
- Evidence: a local `opa-decision.json` document containing the policy decision, deny reasons, and evaluated summary metadata (uploaded by the security orchestrator to workspace storage for the audit trail).

<!-- VIBECONTROLS_OSS_FOOTER_START -->

---

## About VibeControls

**VibeControls** is the agentic engineering mission control for AI-native teams. Vibe-plugins extend the VibeControls agent with new providers, tools, sessions, tunnels, storage backends, and security stages.

- Website: <https://vibecontrols.com>
- Documentation: <https://docs.vibecontrols.com>
- Plugin SDK: <https://github.com/algoshred/vibecontrols-plugin-sdk>
- All plugins: <https://github.com/algoshred?q=vibe-plugin-&type=all>

## Credits

This plugin builds on the following upstream open-source projects. All trademarks and copyrights remain with their respective owners.

- **Open Policy Agent (Rego inspiration)** — <https://www.openpolicyagent.org/>

## License

Released under the [MIT License](./LICENSE).

Copyright (c) 2026 Burdenoff Consultancy Services Private Limited, Algoshred Technologies Private Limited, and all its sister companies.

Maintainer: **Vignesh T.V** — <https://github.com/tvvignesh>

**Note**: this plugin is open source under MIT. The `@vibecontrols/agent` runtime that loads and orchestrates plugins is **closed source** and proprietary to Burdenoff Consultancy Services Pvt. Ltd. If you want a fully self-hostable agent, please open an issue or contact the maintainer.

<!-- VIBECONTROLS_OSS_FOOTER_END -->
