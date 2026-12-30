package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/node"
)

func decideCommand(args []string, out, errOut io.Writer) error {
	f := flag.NewFlagSet("decide", flag.ContinueOnError)
	f.SetOutput(errOut)
	dir := f.String("data", "", "data folder")
	usage := errors.New("use decide -data DIR list, or decide -data DIR refuse|keep|end followed by object DIGEST, listing ISSUER ID or issuer ISSUER")
	f.Usage = func() { fmt.Fprintln(errOut, usage) }
	if err := f.Parse(args); err != nil {
		return err
	}
	action := f.Arg(0)
	if *dir == "" {
		return usage
	}
	c := node.Choice{Action: action}
	switch action {
	case "list":
		if f.NArg() != 1 {
			return usage
		}
	case "refuse", "keep", "end":
		switch {
		case f.Arg(1) == "object" && f.NArg() == 3:
			c.About = map[string]any{"object": f.Arg(2)}
		case f.Arg(1) == "issuer" && f.NArg() == 3:
			c.About = map[string]any{"issuer": f.Arg(2), "listing_id": nil}
		case f.Arg(1) == "listing" && f.NArg() == 4:
			c.About = map[string]any{"issuer": f.Arg(2), "listing_id": f.Arg(3)}
		default:
			return usage
		}
	default:
		return usage
	}
	body, err := json.Marshal(c)
	if err != nil {
		return err
	}
	b, _, err := ask(*dir, http.MethodPost, "/decide", body, 30*time.Second, func(n *node.Node) ([]byte, error) {
		rows, err := n.Decide(c)
		if err != nil {
			return nil, err
		}
		return json.Marshal(rows)
	})
	if err != nil {
		return err
	}
	if action == "list" {
		fmt.Fprintln(out, strings.TrimSpace(string(b)))
	} else {
		fmt.Fprintln(out, "Saved on this node. A removed record needs a new offer before this node can hold it again.")
	}
	return nil
}
