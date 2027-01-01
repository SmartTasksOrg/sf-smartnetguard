# sf-smartnetguard

**Multivendor network device governance in Go: one policy engine that scores every
router, switch, firewall and AP by load and security posture, throttles risky changes,
and writes a tamper‑evident audit trail.** Built for gNMI / NETCONF / OpenConfig
automation.

Keywords: network automation · gNMI · NETCONF · RESTCONF · OpenConfig · NetDevOps ·
network device governance · config compliance · management‑plane hardening · CVE /
vulnerability posture · zero‑trust networking · multivendor (Cisco, Juniper, Arista,
Nokia, Aruba, Fortinet, Palo Alto, MikroTik, Ubiquiti) · policy enforcement ·
tamper‑evident audit.

<!-- smarttasks-finder -->
## ðŸ§­ Which problem are you solving? â€” SmartTasks / IAIso system finder

SmartTasks / IAIso is a family of open-source **AI governance and safety** tools: they sit between your AI agents, LLMs
and the systems they touch, and enforce limits, consent, audit and human approval. If you arrived here from any of the
situations below, this table points you at the system that addresses it. Everything is Apache-2.0 and installable from
source; the Python pieces publish to PyPI.

**Are you dealing with any of these?**

| If you're seeing / worried aboutâ€¦ (AI Â· IT Â· infrastructure Â· security Â· OT) | The system that addresses it |
|---|---|
| **Runaway AI agents**, agents that ignore safety prompts, infinite tool-call loops, unbounded autonomous behaviour, agentic AI with no brakes | [IAIso framework](https://github.com/SmartTasksOrg/IAISO) Â· [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) |
| **Multi-agent / swarm** coordination risk, agents amplifying each other, cascading automation | [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Surprise LLM bills**, token-spend runaway, no per-agent cost cap, OpenAI/Anthropic/Bedrock cost control, FinOps for AI | [sf-smartllmcost](https://github.com/SmartTasksOrg/sf-smartllmcost) |
| **Prompt injection, jailbreaks**, tool-call abuse, untrusted content steering an agent | [sf-smartprompt](https://github.com/SmartTasksOrg/sf-smartprompt) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Secrets / PII leaking** into prompts, logs or uploads; data exfiltration by an agent; secret scanning | [sf-smartpangolin](https://github.com/SmartTasksOrg/sf-smartpangolin) |
| Needing a **human in the loop** â€” approvals for risky or irreversible actions, routed to Slack / Teams / email | [IAIso approvals + HITL](https://github.com/SmartTasksOrg/IAISO) |
| **Consent / identity / scope** for machine actions â€” OIDC, single-use tokens bound to an exact action | [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync) |
| **OT / SCADA / ICS / industrial** exposure â€” agents touching PLCs, Modbus, OPC-UA, DNP3, IEC 61850, BACnet, EtherNet/IP, CNC machine tools | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smarthardwareguard](https://github.com/SmartTasksOrg/sf-smarthardwareguard) |
| **Network / infrastructure** device governance, automation reaching switches, routers, firewalls | [sf-smartnetguard](https://github.com/SmartTasksOrg/sf-smartnetguard) |
| **Automotive / vehicle / robotics** control safety (CAN, UDS, ROS 2 motion commands) | [sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard) Â· [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) |
| **GPU / compute / energy** runaway â€” GPU power and thermal limits, per-process energy, Kubernetes / cgroup resource caps, datacenter & edge compute | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor) |
| **Compliance & audit** â€” EU AI Act, NIST AI RMF, ISO 42001, ISO 27001, SOC 2, GDPR, HIPAA, OWASP LLM/Agentic Top-10, MITRE ATLAS; a tamper-evident audit trail | [sf-smartstandard](https://github.com/SmartTasksOrg/sf-smartstandard) Â· [sf-smartpolicytranslator](https://github.com/SmartTasksOrg/sf-smartpolicytranslator) |
| **MCP / agent-framework** governance â€” LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, Model Context Protocol | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate) |
| **Reliability** â€” agent failover, canary rollout, circuit-breaking, safe routing and switchover | [sf-smartfallback](https://github.com/SmartTasksOrg/sf-smartfallback) Â· [sf-smartcanary](https://github.com/SmartTasksOrg/sf-smartcanary) Â· [sf-smartroute](https://github.com/SmartTasksOrg/sf-smartroute) Â· [sf-smartswitch](https://github.com/SmartTasksOrg/sf-smartswitch) |

**The common thread:** most AI safety "hopes" the model behaves. These tools make safety *mechanical* â€” measured limits,
consent bound to the exact action, fail-closed behaviour when signals go missing, and an audit trail â€” so an agent is
contained whether or not it cooperates. New here? Start with the [IAIso framework](https://github.com/SmartTasksOrg/IAISO)
for the model, then pick the system above that matches your angle. Full list: [SmartTasksOrg on GitHub](https://github.com/SmartTasksOrg).
<!-- /smarttasks-finder -->

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smartnetguard** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** [iaiso-governor-rs](https://github.com/SmartTasksOrg/iaiso-governor-rs)

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  iaiso_governor_rs([iaiso-governor-rs]) --> sf_smartnetguard
  sf_smartnetguard([sf-smartnetguard]):::self
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## The problem

A real network is a multivendor fleet, and the two things that hurt — a device pinned at
100% and dropping traffic, and a box running a CVE‑affected release or with a wide‑open
management plane — have no single, auditable control across vendors. Per‑vendor tooling
doesn't compose, carries no shared risk score, and leaves no record of *why* a change was
allowed or held.

## What it is

`sf-smartnetguard` governs network devices on the universal governor core, in **Go** — the
native language of gNMI / NETCONF / OpenConfig automation (gNMI reference, gNMIc,
containerlab). Routers, switches, firewalls and APs run the same measure → score → decide →
record loop as everything else, through per‑vendor adapters. The governor core is embedded
as the `governor` package (standard library only, `crypto/sha256` for the evidence chain),
so the device agent is a single self‑contained binary.

| Adapter | Class | Planes | Interfaces |
|---|---|---|---|
| `cisco` | router | monitor, enforce, attest | gNMI, NETCONF, RESTCONF, SSH |
| `juniper` | router | monitor, enforce, attest | gNMI, NETCONF, SSH |
| `arista` | switch | monitor, enforce, attest | gNMI, eAPI, NETCONF |
| `nokia` | router | monitor, enforce, attest | gNMI, NETCONF, MD-CLI |
| `aruba` | switch | monitor, enforce | REST, NETCONF, gNMI |
| `fortinet` | firewall | monitor, enforce | REST, SSH |
| `paloalto` | firewall | monitor, enforce | XML-API, REST |
| `mikrotik` | router | monitor, enforce | REST, API, SSH |
| `ubiquiti` | AP | monitor | controller-API, SSH |

## Who it's for

- **Network / platform engineers** running a multivendor fleet who want one policy +
  audit layer over gNMI/NETCONF.
- **NetSecOps** enforcing management‑plane hygiene and vulnerability posture as policy.
- Builders embedding a governor in a device agent or collector pipeline.

## Quick start

```go
g := netguard.NewNetGuard()                 // one hash-chained ledger for the fleet
d, _ := g.Assess(netguard.Simulate("fortinet", "vulnerable"))
fmt.Println(d.Verb, d.Reason)               // deny  policy hard-stop: known_vuln
_ = g.Verify()
```

```bash
go test ./...
go run ./cmd/netguardd        # governs every vendor x condition on one chain
go build ./cmd/netguardd
```

`Assess` maps a normalized device snapshot to a governor request — pressure/rate from
telemetry vs the vendor's capacity, risk + hard‑deny tags from config facts (telnet,
SNMPv2 public, missing management ACL, known‑vuln release, default creds, unauthenticated
API) — governs it, and appends the decision to the fleet ledger.

## Honesty / limitations

Adapters consume a **normalized snapshot** — the structured feed a real
gNMI/NETCONF/RESTCONF collector emits — not raw CLI. `sim.go` provides realistic per‑vendor
snapshots for the tests; a production collector is the integration seam. The Python
reference lives under [`reference/python/`](reference/python). Symptom tests demonstrate the
control firing **on the simulated inputs shown**: engineering validity, not a field‑efficacy
claim.

## Related — the SmartFamily governance stack

- **[iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor)** — Python reference core.
- **[iaiso-governor-rs](https://github.com/SmartTasksOrg/iaiso-governor-rs)** — Rust edge /
  controller build.
- **sf-smartnetguard** (this repo) — network device governance.
- **[sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard)** —
  automotive governance (UNECE R155/R156, ISO/SAE 21434).

## License

Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
