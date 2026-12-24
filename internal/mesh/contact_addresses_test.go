package mesh

import (
	"fmt"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestRejectedStrangersDoNotRetainAddresses(t *testing.T) {
	table := nowTable()
	var last string
	for i := range 2000 {
		last = wwap.RawDigest([]byte(fmt.Sprintf("stranger-%d", i)))
		peer := Peer{ID: last, At: []Address{{
			Binding: "https", Address: fmt.Sprintf("https://192.0.2.%d:%d", 1+i%250, 10000+i),
		}}}
		table.IntroduceRecordFrom(peer, nil, "192.0.0.0/16", testStart)
	}
	if got := table.OrderAddresses(last, nil, false); len(got) != 0 {
		t.Fatalf("rejected stranger retained %d addresses", len(got))
	}
	if len(table.addrs) != groupPlaces {
		t.Fatalf("addresses for %d identities, want only the %d admitted candidates", len(table.addrs), groupPlaces)
	}
}

func TestAddressHistoryHasFixedBounds(t *testing.T) {
	table := nowTable()
	addresses := make([]Address, 20)
	for i := range addresses {
		addresses[i] = Address{Binding: "https", Address: fmt.Sprintf("https://192.0.2.%d:8443", i+1)}
	}
	if got := table.OrderAddresses("candidate", addresses, false); len(got) != addressHistory {
		t.Fatalf("%d addresses retained for one identity", len(got))
	}
	for i := 1; i <= addressStrangers; i++ {
		table.OrderAddresses(fmt.Sprintf("unknown-%d", i), addresses[:1], false)
	}
	if got := table.OrderAddresses("over-the-limit", addresses[:1], false); len(got) != 1 {
		t.Fatal("the caller still receives the supplied address")
	}
	if len(table.addrs) != addressStrangers {
		t.Fatalf("address table has %d unproven identities", len(table.addrs))
	}
	if got := table.OrderAddresses("over-the-limit", nil, false); len(got) != 0 {
		t.Fatal("an identity beyond the bound was retained")
	}
}
