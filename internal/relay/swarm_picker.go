package relay

import (
	"sync"
)

// picker is the swarm joiner's live piece-selection state. It replaces the
// old "sort once, feed a channel" model with a rarest-first picker that
// re-prioritizes as peers announce, plus an endgame mode that duplicates
// the last few outstanding pieces across peers so one slow peer cannot
// stall completion at 99%, plus per-chunk retry with a failure ceiling.
type picker struct {
	mu       sync.Mutex
	pending  map[chunkTask]struct{} // not yet handed to a worker
	inflight map[chunkTask]int      // task → workers currently fetching it
	done     map[chunkTask]struct{} // completed (written + verified)
	fails    map[chunkTask]int      // consecutive full-fetch failures
	total    int
	maxFails int
	seed     uint64 // per-joiner shuffle seed (spreads first pieces)
}

func newPicker(tasks []chunkTask, shuffleSeed uint64) *picker {
	p := &picker{
		pending:  make(map[chunkTask]struct{}, len(tasks)),
		inflight: map[chunkTask]int{},
		done:     map[chunkTask]struct{}{},
		fails:    map[chunkTask]int{},
		total:    len(tasks),
		maxFails: 6, // a chunk unavailable from every source this many rounds → fatal
		seed:     shuffleSeed,
	}
	for _, t := range tasks {
		p.pending[t] = struct{}{}
	}
	return p
}

// shuffleRank gives each (joiner, chunk) a pseudo-random order that DIFFERS
// per joiner (via the joiner's shuffle seed). When two candidate pieces tie
// on tier+rarity — the common case at the start, when only the seed holds
// everything — the lower rank wins, so different joiners pull DIFFERENT
// first pieces off the seed instead of all racing for the same one. Those
// distinct pieces then become mesh-available for each other almost
// immediately. splitmix64 finalizer over (file,chunk) mixed with the seed.
func (p *picker) shuffleRank(t chunkTask) uint64 {
	x := uint64(t.file)*0x9e3779b97f4a7c15 + uint64(t.chunk)
	x ^= p.seed
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// pick returns the next chunk to fetch. It prefers the rarest pending
// chunk (using the current peer availability); when nothing is pending but
// pieces are still in flight it returns one of those to DUPLICATE across
// another peer (endgame). ok=false means every chunk is done.
//
// mesh holds, per (file,chunk), how many NON-SEED peers advertise it.
// Pieces a fellow joiner already has are preferred (fetch them from the
// mesh, rarest-among-those first) over pieces only the seed has — this is
// what stops four joiners from each pulling the same piece off the seed.
// The seed's uplink is then spent almost entirely on first-copy pieces.
// mine reports whether THIS joiner is the one responsible for pulling a
// seed-only piece off the seed (rendezvous/HRW: the joiner whose hash of
// (piece,addr) is lowest among all non-seed peers owns the first copy).
// When it returns nil (no serving / no peers), every seed-only piece is
// ours. This partitions the seed's first-copy work across joiners so the
// seed uploads each piece about once, and pieces we do NOT own are left
// for their owner to fetch and then serve to us over the mesh.
func (p *picker) pick(rarity, mesh map[rarityKey]int, mine func(chunkTask) bool) (chunkTask, bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.done) >= p.total {
		return chunkTask{}, false, false
	}
	if len(p.pending) > 0 {
		// three tiers, best first:
		//   0 = a non-seed peer already has it → fetch from the mesh
		//   1 = seed-only AND this joiner owns the first copy (HRW) → seed
		//   2 = seed-only owned by ANOTHER joiner → wait for the mesh
		// within a tier: rarest first, then per-joiner shuffle rank.
		best, bestR, bestTier, bestRank, has := chunkTask{}, 0, 3, uint64(0), false
		anyPickable := false
		for t := range p.pending {
			k := rarityKey{t.file, t.chunk}
			tier := 2
			switch {
			case mesh[k] > 0:
				tier = 0
			case mine == nil || mine(t):
				tier = 1
			}
			if tier < 2 {
				anyPickable = true
			}
			r := rarity[k]
			rank := p.shuffleRank(t)
			better := !has || tier < bestTier ||
				(tier == bestTier && r < bestR) ||
				(tier == bestTier && r == bestR && rank < bestRank)
			if better {
				best, bestR, bestTier, bestRank, has = t, r, tier, rank, true
			}
		}
		// If the only pending pieces are tier-2 (owned by other joiners,
		// not yet on the mesh), do NOT fetch them from the seed yet — wait
		// for their owner to serve them. The caller re-polls; the tail is
		// covered by endgame + the general retry path so nothing stalls.
		if !anyPickable {
			return chunkTask{}, false, false
		}
		delete(p.pending, best)
		p.inflight[best]++
		return best, true, false
	}
	// endgame: nothing pending, but pieces are still in flight. Duplicate an
	// outstanding piece so a slow peer cannot stall the tail — but ONLY near
	// the very end and with a hard cap on concurrent fetchers per piece.
	// Without these guards, on a slow link the workers empty `pending`
	// almost instantly (pick is local, fetch is network-bound) and then
	// spend the whole download re-fetching in-flight pieces — the seed sees
	// each piece requested many times over (measured 4.3x redundancy).
	remaining := p.total - len(p.done)
	if remaining <= endgameThreshold {
		for t := range p.inflight {
			if _, isDone := p.done[t]; isDone {
				continue // already have it — never re-fetch a finished piece
			}
			if p.inflight[t] < endgameDupCap {
				p.inflight[t]++
				return t, true, true // endgame=true
			}
		}
	}
	// otherwise: nothing to hand out right now (all remaining pieces are in
	// flight and endgame does not apply) — the worker waits and re-polls.
	return chunkTask{}, false, false
}

const (
	// endgameThreshold: only duplicate in-flight pieces once the download is
	// this close to done (the tail, where a single slow peer would stall it).
	endgameThreshold = 8
	// endgameDupCap: at most this many workers fetch the same piece at once.
	endgameDupCap = 2
)

// complete marks a piece written+verified. Returns true if this is the
// first completion (the caller should write it; a duplicate that arrives
// second gets false and discards its bytes).
func (p *picker) complete(t chunkTask) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inflight[t] > 0 {
		p.inflight[t]--
		if p.inflight[t] <= 0 {
			delete(p.inflight, t)
		}
	}
	if _, already := p.done[t]; already {
		return false
	}
	p.done[t] = struct{}{}
	delete(p.pending, t)
	delete(p.fails, t)
	return true
}

// fail records a failed fetch of t. Returns fatal=true when the chunk has
// failed from every source too many rounds (nothing can complete it).
func (p *picker) fail(t chunkTask) (fatal bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inflight[t] > 0 {
		p.inflight[t]--
		if p.inflight[t] <= 0 {
			delete(p.inflight, t)
		}
	}
	if _, already := p.done[t]; already {
		return false // a duplicate lost the race; harmless
	}
	p.fails[t]++
	if p.fails[t] >= p.maxFails {
		return true
	}
	p.pending[t] = struct{}{} // retry it (a peer may appear via re-announce)
	return false
}

func (p *picker) allDone() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.done) >= p.total
}

// remaining reports pending+inflight count (for the endgame trigger).
func (p *picker) remaining() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.total - len(p.done)
}
