package main

import (
	"testing"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

func TestConsentFollowsOnlyADirectReference(t *testing.T) {
	ext := "urn:example:delivery/1"
	names := []any{ext}
	order := M{"type": "wwap.order", "version": int64(1), "issuer": "seller", "critical_extensions": names}
	id := must(w.RecordDigest(order))
	q := M{"type": "wwap.quote", "version": int64(1), "issuer": "seller", "extensions": M{"order/1": M{"order_digest": id}}}
	a := M{"type": "wwap.acceptance", "version": int64(1), "caller": "buyer", "quote_digest": must(w.RecordDigest(q)), "critical_extensions": names}
	consent := M{"type": "wwap.order-consent", "version": int64(1), "issuer": "courier", "order_digest": id}
	c := M{"quote": q, "acceptance": a, "extension": ext, "loses": []any{"buyer", "seller", "courier"}}
	for _, signed := range [][]any{{consent, order}, {order, consent}} {
		c["signed"] = signed
		if got := agreements(env{}, c); !w.Equal(got, M{"allowed": true}) {
			t.Fatalf("consent must be independent of delivery order: %v", got)
		}
	}
	// The courier agreed to a different order. Its signature cannot be
	// counted even if it carried the same extension.
	consent["order_digest"] = w.RawDigest([]byte("other order"))
	consent["critical_extensions"] = names
	if got := agreements(env{}, c); !w.Equal(got, M{"allowed": false, "error": "NOT_AUTHORIZED"}) {
		t.Fatalf("counted another purchase: %v", got)
	}
}

func TestExtensionScopeOfList(t *testing.T) {
	names := []any{"urn:example:delivery/1"}
	q := M{"type": "wwap.quote", "version": int64(1), "critical_extensions": names}
	a := M{"type": "wwap.acceptance", "version": int64(1), "quote_digest": must(w.RecordDigest(q))}
	ref := must(w.RecordDigest(a))
	list := M{"type": "wwap.open-operations-list", "operations": []any{M{"acceptance_digest": ref}}}
	c := M{"extension": names[0], "quote": q, "acceptance": a, "record": list}
	if got := reaches(env{}, c); got != "nothing" {
		t.Fatalf("purchase scope leaked into the list: %v", got)
	}
	list["critical_extensions"] = names
	if got := reaches(env{}, c); got != "record" {
		t.Fatalf("list's own scope: %v", got)
	}
	c["record"] = M{"type": "wwap.receipt", "acceptance_digest": ref}
	if got := reaches(env{}, c); got != "purchase" {
		t.Fatalf("receipt scope: %v", got)
	}
}
