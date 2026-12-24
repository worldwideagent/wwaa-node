package onion

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const (
	AddressLimit = 512
	GroupName    = "tor"
)

var ErrInvalidAddress = errors.New("invalid Tor locator")

// Name recognizes every name below .onion, including absolute DNS spellings.
func Name(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimRight(host, ".")), ".onion")
}

// Locator is a validated Tor v3 HTTPS locator.
type Locator struct {
	Address   string
	Host      string
	Port      uint16
	Path      string
	PublicKey [32]byte
}

// Parse checks the Tor address checksum instead of merely checking its shape.
func Parse(address string) (Locator, error) {
	var loc Locator
	if len(address) > AddressLimit || !strings.HasPrefix(address, "https://") {
		return loc, fmt.Errorf("%w: address length is not 1 to %d", ErrInvalidAddress, AddressLimit)
	}
	if strings.IndexFunc(address, func(r rune) bool { return r < 0x21 || r > 0x7e }) >= 0 {
		return loc, fmt.Errorf("%w: address is not printable ASCII without spaces", ErrInvalidAddress)
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(address, "#") {
		return loc, fmt.Errorf("%w: malformed HTTPS URL", ErrInvalidAddress)
	}
	if u.Path != "" && (!strings.HasPrefix(u.Path, "/") || strings.HasSuffix(u.Path, "/")) {
		return loc, fmt.Errorf("%w: malformed path prefix", ErrInvalidAddress)
	}
	host := u.Hostname()
	if len(host) != 62 || !strings.HasSuffix(host, ".onion") {
		return loc, fmt.Errorf("%w: host is not a 56-character v3 onion name", ErrInvalidAddress)
	}
	if strings.ContainsFunc(host[:56], func(r rune) bool { return (r < 'a' || r > 'z') && (r < '2' || r > '7') }) {
		return loc, fmt.Errorf("%w: onion name is not lowercase base32", ErrInvalidAddress)
	}
	if u.Host != host && !strings.HasPrefix(u.Host, host+":") {
		return loc, fmt.Errorf("%w: malformed host or port", ErrInvalidAddress)
	}
	port := uint16(443)
	if u.Host != host {
		text := u.Port()
		if text == "" {
			return loc, fmt.Errorf("%w: empty port", ErrInvalidAddress)
		}
		n, err := strconv.ParseUint(text, 10, 16)
		if err != nil || n == 0 {
			return loc, fmt.Errorf("%w: port is not 1 to 65535", ErrInvalidAddress)
		}
		port = uint16(n)
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(host[:56]))
	if err != nil || len(decoded) != 35 || decoded[34] != 3 {
		return loc, fmt.Errorf("%w: wrong onion version or encoding", ErrInvalidAddress)
	}
	input := append([]byte(".onion checksum"), decoded[:32]...)
	input = append(input, decoded[34])
	checksum := sha3.Sum256(input)
	if subtle.ConstantTimeCompare(decoded[32:34], checksum[:2]) != 1 {
		return loc, fmt.Errorf("%w: onion checksum does not match", ErrInvalidAddress)
	}
	loc.Address = address
	loc.Host = host
	loc.Port = port
	loc.Path = u.EscapedPath()
	copy(loc.PublicKey[:], decoded[:32])
	return loc, nil
}
