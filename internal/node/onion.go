package node

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/onion"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func (n *Node) torUsable(a mesh.Address) bool {
	if a.Binding != onion.GroupName || n.client.tor == nil || !n.client.tor.Enabled {
		return false
	}
	_, err := onion.Parse(a.Address)
	return err == nil
}

func skippedTor(err error) bool {
	return errors.Is(err, onion.ErrNotCurrent) || errors.Is(err, onion.ErrPinRequired) || errors.Is(err, onion.ErrLocal)
}

func (n *Node) currentTor(id string, a mesh.Address) bool {
	if !n.torUsable(a) {
		return false
	}
	_, current := n.currentTorPins(id, a.Address)
	return current
}

func (n *Node) torTime(ctx context.Context, id string, at []mesh.Address, i int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if at[i].Binding == onion.GroupName && ok {
		for _, a := range at[i+1:] {
			if a.Binding == onion.GroupName && n.currentTor(id, a) || a.Binding != onion.GroupName && n.usable(a) {
				return context.WithTimeout(ctx, time.Until(deadline)/2)
			}
		}
	}
	return context.WithCancel(ctx)
}

func torHost(a mesh.Address) string {
	loc, err := onion.Parse(a.Address)
	if err != nil {
		return ""
	}
	return onion.GroupName + ":" + loc.Host
}

func (n *Node) currentTorPins(id, address string) ([]string, bool) {
	if id == "" {
		return nil, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	r := n.hold.Current(id, "wwap.node", now)
	if r != nil && (r.Str("mesh") != n.cfg.Mesh || r.Obj["withdrawn"] == true) {
		return nil, false
	}
	var at []mesh.Address
	var pins map[string][]string
	if r != nil {
		at, pins = locators(r)
	} else if i := n.info[id]; i != nil && !i.Expires.IsZero() && now.Before(i.Expires) {
		at, pins = i.At, i.Pins
	} else {
		return nil, false
	}
	for _, a := range at {
		if a.Binding == onion.GroupName && a.Address == address {
			return pins[address], true
		}
	}
	return nil, false
}

func (n *Node) checkTorRecord(ctx context.Context, address string) ([][]byte, bool, error) {
	pins, current := n.currentTorPins(purposeOf(ctx).node, address)
	if !current {
		return nil, false, nil
	}
	out := make([][]byte, 0, len(pins))
	for _, pin := range pins {
		if err := wwap.CheckDigestText(pin); err != nil {
			return nil, false, err
		}
		b, err := hex.DecodeString(strings.TrimPrefix(pin, wwap.DigestName+":"))
		if err != nil {
			return nil, false, err
		}
		out = append(out, b)
	}
	return out, true, nil
}

func (c *Client) dialTor(ctx context.Context, address string) (net.Conn, error) {
	if c.tor == nil {
		return nil, onion.ErrOff
	}
	slot := slotOf(ctx)
	owned := false
	if slot == nil {
		slot = &dialSlot{places: c.places, over: make(chan struct{})}
		owned = true
	}
	if err := slot.acquire(ctx); err != nil {
		return nil, err
	}
	kept := false
	defer func() {
		if !kept {
			slot.release()
		}
	}()
	c.n.Dials.Add(1)
	c.peaks.dial(address)
	if c.opening != nil {
		slot.setOpenDone(c.opening(ctx, netip.Addr{}, 0))
	}
	begin := time.Now()
	conn, err := c.tor.DialContext(ctx, address)
	c.peaks.worst("attempt_silent_ms", time.Since(begin).Milliseconds())
	if err != nil {
		c.n.DialErrors.Add(1)
		return nil, err
	}
	c.peaks.answered(address)
	if a, ok := conn.(interface{ AttemptDone() }); ok {
		slot.setOpenDone(a.AttemptDone)
	}
	kept = true
	return c.lineTo(ctx, conn, slot, owned), nil
}

func checkConfiguredAddresses(addresses []string, torEnabled bool) error {
	hasHTTPS := false
	err := checkAddresses(addresses, func(address string) error {
		u, _ := url.Parse(address)
		if u != nil && onion.Name(u.Hostname()) {
			if !torEnabled {
				return fmt.Errorf("address %q requires tor_socks", address)
			}
			if _, err := onion.Parse(address); err != nil {
				return fmt.Errorf("address %q is invalid: %w", address, err)
			}
			return nil
		}
		if err := publicAddress(address); err != nil {
			return fmt.Errorf("address %q is invalid: %w", address, err)
		}
		hasHTTPS = true
		return nil
	})
	if err != nil {
		return err
	}
	if len(addresses) > 0 && !hasHTTPS {
		return fmt.Errorf("an onion address requires at least one https address")
	}
	return nil
}

func (n *Node) addressBinding(address string) string {
	u, _ := url.Parse(address)
	if u != nil && onion.Name(u.Hostname()) {
		if _, err := onion.Parse(address); err == nil {
			return onion.GroupName
		}
	}
	return "https"
}
