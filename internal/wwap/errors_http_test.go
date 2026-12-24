package wwap

import "testing"

// TestErrorStatusFromFile: the HTTP number of a code comes from registries/errors.json (MSH-012 of mesh, the table in section 12).
func TestErrorStatusFromFile(t *testing.T) {
	for _, c := range []struct {
		code string
		http int64
	}{
		{NotWanted, 403},
		{Busy, 429},
		{NotHeld, 404},
		{EvidenceMissing, 422},
	} {
		n, ok := ErrorStatus(c.code)
		if !ok || n != c.http {
			t.Errorf("%s: %d %v", c.code, n, ok)
		}
	}
	p := Problem(fail("NO_SUCH", "not in the file"), 0)
	if p["code"] != Busy || p["status"] != int64(503) {
		t.Fatalf("an unknown code: %v", p)
	}
}
