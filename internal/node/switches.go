package node

import (
	"cmp"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// switches are the rules that a run of the lab can choose. The first word of each line in choices is the default. Most
// of the others were proposals when they were measured, and the text has taken some of them since.
type switches struct {
	Intake   string
	Attempts string
	Quick    string
	Offer    string
	Again    string
	Paths    string
	Waits    string
}

// final is what -final stands for: the rules of the text.
var final = switches{Intake: "record", Attempts: "asked", Quick: "12,met,now", Offer: "place,pack", Again: "timer", Paths: "every", Waits: "long"}

var choices = map[string][]string{
	"intake":   {"near", "record"},
	"attempts": {"text", "asked"},
	"offer":    {"few", "place", "place,pack"},
	"again":    {"now", "timer"},
	"paths":    {"any", "every"},
	"waits":    {"short", "long"},
}

// rules are the switches in the form that the node uses.
type rules struct {
	record bool // the issuer of a node record that arrives becomes a candidate
	asked  bool // a search of a person may try a host again that never answered, and a silent attempt gives its place back
	quick  int  // actions after a start during which a node can be new (MSH-036), 0 for never
	met    bool // an action before the first contact or candidate is none of these
	now    bool // the first action after the first live contact follows at once and publishes. Part of -final
	place  bool // reads back and offers the record to each node that did not return it (MSH-035), and not only below 8 copies
	pack   bool // an offer has the other own records too that the node may list
	every  bool // a lookup of one slot waits until each path has arrived, or 32 nodes were asked (MSH-033)
	long   bool // the waits of MSH-035 and MSH-036: 15 minutes, then 1, 2, 4 and always 8 hours for each key, contact and neighbour region
	timer  bool // a node that starts again within an hour proves contacts and publishes only at the turns of the timer
}

// resolve fills in what was not given, and reads the switches. A word that nobody knows is an error, because a run with
// a mistyped rule would measure something else than it says.
func (c *Config) resolve() (r rules, err error) {
	std := switches{Quick: "0"}
	if c.Final {
		std = final
	}
	for _, x := range []struct {
		name  string
		value *string
		std   string
	}{{"intake", &c.Intake, std.Intake}, {"attempts", &c.Attempts, std.Attempts}, {"offer", &c.Offer, std.Offer}, {"again", &c.Again, std.Again}, {"paths", &c.Paths, std.Paths}, {"waits", &c.Waits, std.Waits}} {
		all := choices[x.name]
		if *x.value = cmp.Or(*x.value, x.std, all[0]); !slices.Contains(all, *x.value) {
			return r, fmt.Errorf("-%s is %s, and not %q", x.name, strings.Join(all, " or "), *x.value)
		}
	}
	c.Quick = cmp.Or(c.Quick, std.Quick)
	number, rest, more := strings.Cut(c.Quick, ",")
	if r.quick, err = strconv.Atoi(number); err != nil || r.quick < 0 {
		return r, fmt.Errorf("-quick is a number, or a number with ,met or ,met,now, and not %q", c.Quick)
	}
	if more {
		for _, word := range strings.Split(rest, ",") {
			switch word {
			case "met":
				r.met = true
			case "now":
				r.now = true
			default:
				return r, fmt.Errorf("-quick is a number, or a number with ,met or ,met,now, and not %q", c.Quick)
			}
		}
	}
	r.record, r.asked = c.Intake == "record", c.Attempts == "asked"
	r.place, r.pack, r.timer = c.Offer != "few", c.Offer == "place,pack", c.Again == "timer"
	r.every, r.long = c.Paths == "every", c.Waits == "long"
	return r, nil
}

// Flags adds the switches to a command line. Without a word each one has the default, or what -final says.
func (c *Config) Flags(f *flag.FlagSet) {
	f.StringVar(&c.Intake, "intake", "", "near, or record: also take node records that arrive as candidates (default near)")
	f.StringVar(&c.Attempts, "attempts", "", "text, or asked: a search may try a host that never answered again after 30 s, and an attempt without a byte gives its place back after 1 s (default text)")
	f.StringVar(&c.Quick, "quick", "", "a node can be new during so many actions after a start: it waits 1 to 3 s and publishes the key with the fewest copies. With ,met only actions count that had a contact or candidate. With ,now the first action after the first live contact follows at once and publishes (default 0)")
	f.StringVar(&c.Offer, "offer", "", "few: publishes again when it reads back fewer than 8 copies. place: offers a record to each node where it would publish it now and that did not show it. place,pack: an offer has the other own records too that this node may list (default few)")
	f.StringVar(&c.Again, "again", "", "now, or timer: a node that starts again within an hour proves contacts and publishes only at the turns of its timer (default now)")
	f.StringVar(&c.Paths, "paths", "", "any, or every: a lookup of one slot also waits until each of its paths has reached a node that covers the key, or 32 nodes were asked (default any)")
	f.StringVar(&c.Waits, "waits", "", "short: every key once an hour at first, and copying, checks and `near` at every turn. long: each key, contact and neighbour region has waits of its own, up to 8 hours (default short)")
	f.BoolVar(&c.Final, "final", false, "stands for -intake record -attempts asked -quick 12,met,now -offer place,pack -again timer -paths every -waits long. A switch that is given too has the last word")
	f.BoolVar(&c.Directory, "directory", false, "run as a directory: reconcile listing sets, issue held receipts, and sign directory heads and proofs (default false)")
}

// switched is what the event `start` says about the rules of this run.
func (c *Config) switched() obj {
	return obj{"intake": c.Intake, "attempts": c.Attempts, "quick": c.Quick, "offer": c.Offer, "again": c.Again, "paths": c.Paths, "waits": c.Waits}
}
