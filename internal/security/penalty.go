package security

import (
	"sync"
	"time"
)

type PenaltyReason string

const (
	ReasonAuthFail      PenaltyReason = "auth_fail"
	ReasonFrameOversize PenaltyReason = "frame_oversize"
	ReasonUnknownProto  PenaltyReason = "unknown_proto"
	ReasonRPCFault      PenaltyReason = "rpc_fault"
)

func reasonScore(r PenaltyReason) int {
	switch r {
	case ReasonAuthFail, ReasonRPCFault:
		return 3
	case ReasonFrameOversize, ReasonUnknownProto:
		return 2
	default:
		return 1
	}
}

type penaltyEntry struct {
	score        int
	tempBlocks   int
	blockedUntil time.Time
	permBanned   bool
}

type PenaltyTracker struct {
	mu      sync.Mutex
	entries map[string]*penaltyEntry
	revoked *RevocationStore
}

func NewPenaltyTracker(revoked *RevocationStore) *PenaltyTracker {
	return &PenaltyTracker{
		entries: make(map[string]*penaltyEntry),
		revoked: revoked,
	}
}

func (pt *PenaltyTracker) IsBlocked(key string) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	e, ok := pt.entries[key]
	if !ok {
		return false
	}
	if e.permBanned {
		return true
	}
	if !e.blockedUntil.IsZero() && time.Now().UTC().Before(e.blockedUntil) {
		return true
	}
	return false
}

// Record adds anomaly score for peerID or remote IP. Returns true if newly blocked.
func (pt *PenaltyTracker) Record(key, peerID, spki string, reason PenaltyReason) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	e, ok := pt.entries[key]
	if !ok {
		if len(pt.entries) >= 4096 {
			now := time.Now().UTC()
			for k, v := range pt.entries {
				if !v.permBanned && (v.blockedUntil.IsZero() || now.After(v.blockedUntil)) {
					delete(pt.entries, k)
				}
			}
		}
		e = &penaltyEntry{}
		pt.entries[key] = e
	}
	if e.permBanned {
		return true
	}
	e.score += reasonScore(reason)
	if e.score >= 5 {
		e.score = 0
		e.tempBlocks++
		if e.tempBlocks >= 2 {
			e.permBanned = true
			if pt.revoked != nil && peerID != "" {
				_ = pt.revoked.Revoke(peerID, spki, "auto_ban:"+string(reason))
			}
			return true
		}
		e.blockedUntil = time.Now().UTC().Add(30 * time.Minute)
		return true
	}
	return false
}
