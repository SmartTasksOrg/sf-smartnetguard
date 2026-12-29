package netguard

import "time"

var osByVendor = map[string]string{
	"cisco": "IOS-XE 17.12.3", "juniper": "Junos 23.4R1", "arista": "EOS 4.31.2F",
	"nokia": "SR OS 23.10", "aruba": "AOS-CX 10.13", "fortinet": "FortiOS 7.4.3",
	"paloalto": "PAN-OS 11.1.2", "mikrotik": "RouterOS 7.14", "ubiquiti": "UniFi 8.1.113",
}

// Simulate emits a normalized snapshot for a vendor in a condition:
// "healthy", "overloaded", or "vulnerable". Stand-in for a real collector.
func Simulate(vendor, condition string) Snapshot {
	p := registry[vendor]
	load := map[string]float64{"healthy": 0.2, "overloaded": 0.98, "vulnerable": 0.3}[condition]
	if load == 0 {
		load = 0.2
	}

	base := capByClass[p.DeviceClass]
	tele := map[string]float64{"mem": 100 * min1(load)}
	for k, cap := range base {
		if k == "mem" {
			continue
		}
		tele[k] = cap * load
	}

	facts := map[string]bool{}
	if condition == "vulnerable" {
		facts["known_vuln"] = true
		facts["snmp_v2_public"] = true
		facts["mgmt_acl_missing"] = true
	}

	return Snapshot{
		DeviceID:    vendor + "-01",
		Vendor:      vendor,
		DeviceClass: p.DeviceClass,
		OSVersion:   osByVendor[vendor],
		Telemetry:   tele,
		Facts:       facts,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

func min1(x float64) float64 {
	if x > 1 {
		return 1
	}
	return x
}
