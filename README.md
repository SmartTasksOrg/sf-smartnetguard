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
