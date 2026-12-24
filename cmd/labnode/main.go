//go:build lab

// Command labnode runs one WWAP Mesh node for local multi-node test harnesses.
// Its identity comes from -seed, so it must never be used for a real node.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/node"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "labnode:", err)
		os.Exit(1)
	}
}

func run() error {
	var c node.Config
	var seed, control, peers string
	flag.StringVar(&c.Name, "name", "", "name in the lab")
	flag.StringVar(&seed, "seed", "", "64 hexadecimal characters: the only source of the identity")
	flag.StringVar(&c.Dir, "data", "", "own folder")
	flag.StringVar(&c.Listen, "listen", "", "address and port of the node")
	flag.StringVar(&control, "control", "", "loopback address and port of the control port")
	flag.StringVar(&peers, "peers", "", "first addresses, separated by commas")
	flag.StringVar(&c.Region, "region", "", "region of the lab, for the log")
	flag.StringVar(&c.DNS, "dns", "", "address and port of the name server for names in locators. Without it the node uses no names")
	flag.StringVar(&c.Domain, "domain", "", "domain of the lab, for -own-name")
	flag.BoolVar(&c.OwnName, "own-name", false, "lab only: the own record has the locator NAME.DOMAIN before the one with the address")
	flag.BoolVar(&c.Unlisted, "unlisted", false, "the own node record has listed false: this node does not want to be found")
	flag.StringVar(&c.ClockFile, "clock-file", "", "wrong clock of the lab")
	flag.StringVar(&c.Mesh, "mesh", "wwapmesh-lab", "name of the private mesh")
	flag.StringVar(&c.Suite, "suite", "slh-dsa-shake-128s", "signature suite of the identity")
	c.Flags(flag.CommandLine)
	flag.Float64Var(&c.Speed, "speed", 1, "how much faster than real time all protocol times run")
	flag.Func("epoch", "instant at which a fast clock agrees with real time, the same for every node of a run", func(v string) (err error) {
		node.Epoch, err = time.Parse(time.RFC3339, v)
		return err
	})
	flag.Float64Var(&c.Rate, "rate", 50, "questions that one address may ask in a second")
	flag.IntVar(&c.Hedge, "hedge", 300, "milliseconds after which a lookup asks the next node too")
	flag.IntVar(&c.MaxRecords, "max-records", 0, "records above which the node narrows its region, 0 for no limit")
	flag.IntVar(&c.Keys, "keys", 2, "lab only: keys of the own records. 2 is the node record and one listing, each further one a listing more")
	flag.BoolVar(&c.BootWait, "boot-wait", false, "treat each start but the very first as a start of the machine: no attempt before a random time of 0 to 60 s")
	flag.IntVar(&mesh.LabGroups.Bits, "lab-groups", 0, "lab only: bits of 198.18.0.0/16 addresses that make one address group, 0 for the 16 bits of the text")
	flag.Parse()
	mesh.LabGroups.In = netip.MustParsePrefix("198.18.0.0/16")
	if os.Getenv("WWAP_LAB") != "1" {
		return fmt.Errorf("this program is for the lab only (WWAP_LAB=1)")
	}
	b, err := hex.DecodeString(seed)
	if err != nil || len(b) != 32 {
		return fmt.Errorf("-seed needs 64 hexadecimal characters")
	}
	c.Seed, c.Out = b, os.Stdout
	if peers != "" {
		c.Peers = strings.Split(peers, ",")
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	n, err := node.Open(c)
	if err != nil {
		return err
	}
	if control != "" {
		if err := n.Control(control); err != nil {
			return err
		}
	}
	return n.Run()
}
