package netguard

// Vendor catalog. Planes/interfaces/identity reflect each platform's real control
// surface; capacities are nominal normalizers for the demo telemetry.

var commonRisk = []RiskRule{
	{"telnet_enabled", 0.30, false, "plaintext management"},
	{"snmp_v2_public", 0.25, false, "community string exposure"},
	{"mgmt_acl_missing", 0.30, false, "management plane not filtered"},
	{"firmware_unsigned", 0.20, false, "no boot integrity"},
	{"known_vuln", 0.50, true, "running a CVE-affected release"},
	{"default_creds", 0.60, true, "shipping default credentials"},
	{"unauthenticated_api", 0.60, true, "management API without auth"},
}

var capByClass = map[string]map[string]float64{
	"router":     {"cpu": 100, "mem": 100, "pps": 1_000_000, "fib": 1_000_000},
	"switch":     {"cpu": 100, "mem": 100, "pps": 1_000_000, "tcam": 100},
	"firewall":   {"cpu": 100, "mem": 100, "sessions": 1_000_000, "cps": 100_000},
	"ap":         {"cpu": 100, "mem": 100, "sessions": 512},
	"controller": {"cpu": 100, "mem": 100, "sessions": 10_000},
}

func prof(vendor, class string, planes []Plane, ifaces []string, identity string) VendorProfile {
	return VendorProfile{
		Vendor: vendor, DeviceClass: class, Planes: planes, Interfaces: ifaces,
		Identity: identity, Capacity: capByClass[class], RiskRules: commonRisk,
	}
}

var mon = []Plane{Monitor}
var monEnf = []Plane{Monitor, Enforce}
var monEnfAtt = []Plane{Monitor, Enforce, Attest}

var registry = map[string]VendorProfile{
	"cisco":    prof("cisco", "router", monEnfAtt, []string{"gnmi", "netconf", "restconf", "ssh"}, "x509+tacacs+"),
	"juniper":  prof("juniper", "router", monEnfAtt, []string{"gnmi", "netconf", "ssh"}, "x509+radius"),
	"arista":   prof("arista", "switch", monEnfAtt, []string{"gnmi", "eapi", "netconf"}, "x509+tacacs+"),
	"nokia":    prof("nokia", "router", monEnfAtt, []string{"gnmi", "netconf", "md-cli"}, "x509+radius"),
	"aruba":    prof("aruba", "switch", monEnf, []string{"rest", "netconf", "gnmi"}, "x509+radius"),
	"fortinet": prof("fortinet", "firewall", monEnf, []string{"rest", "ssh"}, "apikey+x509"),
	"paloalto": prof("paloalto", "firewall", monEnf, []string{"xmlapi", "rest"}, "apikey+x509"),
	"mikrotik": prof("mikrotik", "router", monEnf, []string{"rest", "api", "ssh"}, "local+apikey"),
	"ubiquiti": prof("ubiquiti", "ap", mon, []string{"controller-api", "ssh"}, "controller-token"),
}

// HardDeny is the set of config facts that must hard-stop a change.
var HardDeny = []string{"known_vuln", "default_creds", "unauthenticated_api"}
