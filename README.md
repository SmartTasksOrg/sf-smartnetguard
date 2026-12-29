# sf-smartnetguard (Go)

Network device governance on the universal governor core, in **Go** — the native
language of gNMI/NETCONF/OpenConfig automation (gNMI reference, gNMIc, containerlab).
Routers, switches, firewalls and APs are governed by the same measure → score →
decide → record loop as everything else, through per-vendor adapters.

> The governor core is embedded here as the `governor` package (standard library
> only, `crypto/sha256` for the evidence chain) so the device agent is a single
> self-contained binary. The Python reference lives under
> [`reference/python/`](reference/python).

## Vendors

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

## Use

```go
g := netguard.NewNetGuard()                 // one hash-chained ledger for the fleet
d, _ := g.Assess(netguard.Simulate("fortinet", "vulnerable"))
fmt.Println(d.Verb, d.Reason)               // deny  policy hard-stop: known_vuln
_ = g.Verify()
```

`Assess` collects a normalized snapshot, maps it to a governor `Request`
(pressure/rate from telemetry vs the vendor's capacity, risk + hard-deny tags from
config facts), governs it, and appends the decision to the fleet ledger.

## Build, test, run

```bash
go test ./...
go run ./cmd/netguardd        # governs every vendor x condition on one chain
go build ./cmd/netguardd
```

## Honesty

Adapters consume a **normalized snapshot** — the structured feed a real
gNMI/NETCONF/RESTCONF collector emits — not raw CLI. `sim.go` provides realistic
per-vendor snapshots for the tests. Symptom tests demonstrate the control firing **on
the simulated inputs shown**: engineering validity, not a field-efficacy claim.

## License

Apache-2.0.
