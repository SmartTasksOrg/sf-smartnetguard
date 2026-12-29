// Command netguardd is a tiny demo of the network governance pack: it governs every
// known vendor under healthy / overloaded / vulnerable conditions on one ledger.
package main

import (
	"fmt"

	"github.com/SmartTasksOrg/sf-smartnetguard/netguard"
)

func main() {
	g := netguard.NewNetGuard()
	fmt.Printf("%-10s %-10s %-8s %s\n", "VENDOR", "CONDITION", "VERB", "REASON")
	for _, v := range netguard.Vendors() {
		for _, cond := range []string{"healthy", "overloaded", "vulnerable"} {
			d, err := g.Assess(netguard.Simulate(v, cond))
			if err != nil {
				fmt.Println("error:", err)
				continue
			}
			fmt.Printf("%-10s %-10s %-8s %s\n", v, cond, d.Verb, d.Reason)
		}
	}
	fmt.Printf("\n%d decisions on one chain; verify=%v\n", len(g.Ledger.Records), g.Verify())
	fmt.Println("Demonstrated on simulated snapshots (engineering validity).")
}
