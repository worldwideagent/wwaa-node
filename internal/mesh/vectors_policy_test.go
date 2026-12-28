package mesh

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The original edition shipped with the node predates these groups. Run
// them when comparing against a newer directory of published Mesh inputs.
func TestVectorsPolicy(t *testing.T) {
	for _, g := range []struct {
		name string
		run  func(*testing.T, *holdFile, obj) any
	}{
		{"refusal-lists", policyFile},
	} {
		t.Run(g.name, func(t *testing.T) {
			if _, err := os.Stat(filepath.Join("..", "..", "spec", "vectors", "mesh", g.name+".json")); os.IsNotExist(err) {
				t.Skip("absent from this edition")
			}
			file := readVectors(t, g.name)
			for _, c := range file.Cases {
				t.Run(c["id"].(string), func(t *testing.T) {
					holdCompare(t, c["expect"], g.run(t, file, c))
				})
			}
		})
	}
}

func policyFile(t *testing.T, _ *holdFile, c obj) any {
	listing, _ := c["listing"].(obj)
	entries, err := ReadRefusalList(listing, []byte(c["file"].(string)))
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	return obj{"entries": len(entries)}
}
