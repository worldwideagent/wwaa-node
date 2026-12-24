// Package relay lets a node behind a home router be reached. The node keeps a connection to a relay, and the relay
// passes the encrypted bytes of a caller on to it. The relay dials nobody and takes no address from anybody.
//
// The zero values are off: nothing is served and nothing dialled before SwitchOn.
package relay
