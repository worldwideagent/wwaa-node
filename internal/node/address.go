package node

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// CheckListen checks a local address without resolving a machine name.
func CheckListen(s string) error {
	_, err := listenAddress(s)
	return err
}

// listenAddress gives a source address only for one literal, non-wildcard address.
func listenAddress(s string) (netip.Addr, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return netip.Addr{}, fmt.Errorf("listen needs IP:PORT or [IPv6]:PORT, with a local machine name allowed")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return netip.Addr{}, fmt.Errorf("listen port %q is invalid; choose a port from 0 to 65535", port)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() {
			return netip.Addr{}, nil
		}
		return ip, nil
	}
	return netip.Addr{}, nil
}

// CheckAddresses checks all locators before init writes anything.
func CheckAddresses(addresses []string) error {
	return checkAddresses(addresses, publicAddress)
}

func checkAddresses(addresses []string, check func(string) error) error {
	if len(addresses) > 8 {
		return fmt.Errorf("at most 8 addresses can be published; remove %d", len(addresses)-8)
	}
	seen := map[string]bool{}
	for _, address := range addresses {
		if err := check(address); err != nil {
			return err
		}
		if seen[address] {
			return fmt.Errorf("address %q is repeated; keep each address once", address)
		}
		seen[address] = true
	}
	return nil
}

// publicAddress checks the HTTPS locator form of MSH-057.
func publicAddress(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return fmt.Errorf("address %q is invalid; use https://HOST:PORT with an optional path", s)
	}
	if u.Port() == "" {
		return fmt.Errorf("address %q has no port; add the HTTPS port", s)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("address %q has an invalid port; choose a port from 1 to 65535", s)
	}
	if u.Path != "" && (!strings.HasPrefix(u.Path, "/") || strings.HasSuffix(u.Path, "/")) {
		return fmt.Errorf("address %q has an invalid path; use no path or one that does not end with a slash", s)
	}
	return nil
}
