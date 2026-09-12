package relay

import "testing"

// TestHRWDeterministicAndBalanced: every joiner computes the SAME owner for
// a piece (deterministic), each piece has exactly one owner, and ownership
// is spread roughly evenly across peers.
func TestHRWDeterministicAndBalanced(t *testing.T) {
	addrs := []string{"10.0.0.1:5000", "10.0.0.2:5000", "10.0.0.3:5000", "10.0.0.4:5000"}
	const chunks = 400
	owner := func(t chunkTask) string {
		var best string
		var bestH uint64
		for i, a := range addrs {
			h := hrwHash(t, a)
			if i == 0 || h < bestH {
				best, bestH = a, h
			}
		}
		return best
	}
	counts := map[string]int{}
	for c := int64(0); c < chunks; c++ {
		o1 := owner(chunkTask{0, c})
		o2 := owner(chunkTask{0, c}) // recompute → must match (deterministic)
		if o1 != o2 {
			t.Fatalf("chunk %d: non-deterministic owner %q vs %q", c, o1, o2)
		}
		counts[o1]++
	}
	// balance: each of 4 peers should own ~100/400; allow a wide band
	for _, a := range addrs {
		if counts[a] < chunks/8 || counts[a] > chunks/2 {
			t.Errorf("peer %s owns %d/%d pieces — badly unbalanced", a, counts[a], chunks)
		}
	}
	// consistency across the peer set order: shuffling addrs must not change
	// the winner (HRW is order-independent)
	shuffled := []string{addrs[2], addrs[0], addrs[3], addrs[1]}
	ownerS := func(t chunkTask) string {
		var best string
		var bestH uint64
		for i, a := range shuffled {
			h := hrwHash(t, a)
			if i == 0 || h < bestH {
				best, bestH = a, h
			}
		}
		return best
	}
	for c := int64(0); c < chunks; c++ {
		if owner(chunkTask{0, c}) != ownerS(chunkTask{0, c}) {
			t.Fatalf("chunk %d: owner depends on peer-list order", c)
		}
	}
}
