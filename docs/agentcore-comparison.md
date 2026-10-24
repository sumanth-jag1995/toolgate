# Toolgate and Amazon Bedrock AgentCore Gateway: capability comparison

**Status: documentation-based, not yet run.** Everything in the "managed provides" column comes from AWS's public documentation and blog posts as read on 2026-10-25, not from running AgentCore. AgentCore moves fast (the docs mention protocol version 2026-07-28 and October 2026 release notes), so each row carries a verification status. The F2 run (corpus, load test, Cognito checks) is what turns "documented" into "measured". Nothing here claims a Toolgate result that has not been run; see the top-level README for what is measured.

## What AgentCore Gateway is (from the docs)

A managed gateway that exposes targets (Lambda functions, OpenAPI endpoints, MCP servers) to agents as MCP tools. An MCP server is registered as a target; the gateway indexes its tools, prompts and resources into a catalog. Inbound authorization is configured per gateway. A policy engine (Cedar) and Lambda interceptors can add authorization and transformation. Gateway emits metrics, logs and OpenTelemetry spans.

## Capability matrix

"Documented" means AWS documents it; "Not found" means I searched and did not find it (absence in docs, not proof of absence).

| Capability | AgentCore Gateway (managed, per docs) | What Toolgate adds or does differently | Status |
|---|---|---|---|
| **Inbound authentication** | JWT authorizer (`CUSTOM_JWT`: `discoveryUrl`, `allowedClients` validated against `client_id`, `allowedAudience` against `aud`, allowed scopes, custom claims), IAM SigV4, or offloaded modes (`AUTHENTICATE_ONLY`, `NONE`). Works with Cognito. | Own verifier (RS256, issuer, expiry, JWKS last-good fallback). Cognito handled in `cognito` mode through the invoke-scope and client-to-agent mapping (sub-project G). | Documented; Toolgate Cognito mode untested against a real pool |
| **Per-agent, per-tool authorization** | Policy in AgentCore: Cedar permit/forbid, default deny once attached, conditions on JWT claims, scopes and tool input parameters; natural-language authoring that is transpiled to Cedar; `LOG_ONLY` mode. Interceptors can also decide. | `policy/agents.yaml` allowlist (glob patterns per agent) enforced for `tools/list` and `tools/call`; decisions audited. Translating `agents.yaml` to Cedar is mechanical for the allowlist but not for the checks below. | Documented; equivalence to be shown by running the same corpus |
| **Aggregation of several MCP servers** | Targets with a unified catalog; listing modes `DEFAULT` (synchronised catalog, supports semantic search) and `DYNAMIC` (forwarded at call time). Supported MCP protocol versions listed in the docs (2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26). | Gateway pools downstream sessions and namespaces tools as `server.tool`. | Documented |
| **Tool-definition pinning** | Not found. `mcpToolSchema` lets an admin supply a static schema instead of fetching it, which freezes what the gateway serves but is a manual, schema-only mechanism with no hash comparison against what the server now says. | `toolgate-pin`: canonical JSON, sha256 per definition, lockfile, pinned definitions served to agents. | Not found in docs; confirm in F2 |
| **Drift (rug-pull) detection** | Not found as detection. The catalog is a cache: `tools/list` is answered from it, and a changed server-side description stays invisible until someone calls `SynchronizeGatewayTargets` (manual, asynchronous). That makes unnoticed drift less likely to reach agents, but it also means a malicious change is accepted into the catalog silently the moment a sync runs. | On every `tools/list` the gateway re-fetches and compares to the pin; a mismatch drops the tool and queues it for review (`toolgate-pin approve`). | Documented behaviour; the sync-time gap is the interesting finding to confirm |
| **Tool-definition scanning (poisoning)** | Not found. AWS describes Guardrails at the gateway for prompt injection and sensitive data in inputs to targets and outputs from tools, which is a different surface from tool metadata. | Three-tier scanner (rules, ONNX classifier, optional LLM judge) over definitions at pin time. | Not found for definitions; confirm Guardrails scope in F2 |
| **Tool-output scanning** | Documented, via Bedrock Guardrails evaluating outputs from authorised actions (probabilistic detection, deterministic policy enforcement). Response interceptors can also inspect results. | Output scan stage in the gateway pipeline (rules tier). | Documented; efficacy not compared |
| **Schema / argument validation** | Not found as a built-in gateway stage. Cedar can condition on input parameters. | JSON-schema validation of arguments before forwarding. | To confirm |
| **Audit evidence** | Control-plane events in CloudTrail by default; individual tool calls need CloudTrail data events turned on; gateway metrics and logs in CloudWatch (logs only if a destination is configured); OpenTelemetry spans (server and client span per tool call). JWT subject appears in CloudTrail (AWS advises against PII there). | Append-only Postgres audit log, argument HMAC (never raw arguments), fail-closed batched writer, OTel traces to Tempo. Records mapped agent name and raw client id. | Documented; AgentCore evidence quality for incident review not assessed |
| **Outbound authentication to targets** | AgentCore Identity: OAuth client credentials, authorization code, token exchange (on-behalf-of); SigV4 only for services that verify it (not ALB); API key. Token passthrough exists but AWS recommends against it for production. | Gateway's own client-credentials token per downstream; the agent token is never forwarded. In Cognito mode one token with three invoke scopes (weaker audience separation than `aud`). | Documented |
| **Private targets** | MCP server targets in a VPC through VPC Lattice (managed or self-managed resource gateway); private CA certificates supported per October 2026 notes; otherwise only public-CA servers are trusted. | ECS services in private subnets behind the gateway. Fitting these behind AgentCore would need the Lattice setup. | Documented |
| **Request transformation / custom logic** | Lambda REQUEST and RESPONSE interceptors on all target types; can short-circuit with a response; can filter `tools/list`, including cached lists. | Pipeline stages in code. | Documented |
| **p95 overhead** | Not published that I found. | Measured: 30 ms target not met at 50 concurrent calls on a single host (see `eval/README.md`). | Unmeasured for AgentCore; F2 |
| **Cost** | Not assessed in this write-up. | Local: free. AWS demo: see `infra/terraform/README.md` cost table. | F2 |

## Where the two fit together (design, not yet built)

1. **Pin-gated synchronisation.** AgentCore only learns about tool changes when `SynchronizeGatewayTargets` runs. A small verifier can run first: fetch `tools/list` from the MCP server directly, verify it with `toolgate-pin` against the lockfile, and call `SynchronizeGatewayTargets` only if every definition still matches. This closes the sync-time gap using the existing package, and needs no change inside AgentCore.
2. **Response interceptor.** A Lambda RESPONSE interceptor sees `tools/list` bodies (also when served from cache) and can drop any tool whose definition hash is not in the pin set. This mirrors the Toolgate gateway's drop-and-review behaviour; it needs the lockfile packaged with the Lambda and has a cold-start and latency cost to measure.
3. **Cedar for the allowlist.** Express `policy/agents.yaml` as Cedar policies keyed on the caller's `client_id` claim. Cedar covers who may call which tool; it does not cover pinning, scanning or the HMAC audit design, which stay Toolgate's.

Which of 1 and 2 to run in F2 is decided by what the spike confirms (documented interceptor payloads versus what the live gateway sends).

## What F2 must verify

- Whether `allowedClients` accepts the Cognito app client ids from the Terraform output, and which claim it checks for tokens without `aud`.
- Whether the gateway re-fetches or caches `tools/list` between syncs, and what actually changes in the served definition after a description change on the server plus a sync (rug-pull test, using the corpus `rug_pull` variants through an AgentCore target).
- Whether Guardrails (or any gateway feature) inspects tool descriptions, or only call inputs and outputs.
- The corpus and a load test against AgentCore Gateway using the same harness, so the matrix gets measured cells instead of "documented" ones.
- Cost of the comparison run against the $25 budget.

## Sources (AWS documentation and blogs, read 2026-10-25)

- [MCP servers targets](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html)
- [Set up inbound authorization for your gateway](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html)
- [Types of interceptors](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html)
- [Policy in Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy.html)
- [Secure AI agents with Policy and Lambda interceptors in AgentCore Gateway](https://aws.amazon.com/blogs/machine-learning/secure-ai-agents-with-policy-and-lambda-interceptors-in-amazon-bedrock-agentcore-gateway/)
- [Gateway observability data](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-gateway-metrics.html)
- [Private connectivity patterns for AgentCore Gateway targets](https://aws.amazon.com/blogs/networking-and-content-delivery/private-connectivity-patterns-for-amazon-bedrock-agentcore-gateway-targets/)
- [Connect to private resources in your VPC using VPC Lattice](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/vpc-egress-private-endpoints.html)
- [Release notes for Amazon Bedrock AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/release-notes.html)
