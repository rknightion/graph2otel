package checkpoint

import (
	"encoding/binary"
	"fmt"
	"maps"
	"time"
)

// seenGUIDs stores full keys and exact event times rather than hash digests
// and expiry buckets. Only canonical lower-case GUIDs with representable
// timestamps use it; every other entry stays in the legacy string map.
type seenGUIDs map[[16]byte]int64

// CloneForPoll shallow-copies the checkpoint except for its seen-ID sets,
// which must be detached so a failed poll cannot commit staged keys. Plain
// log polls also move eligible legacy entries into the compact set, without
// changing the loaded checkpoint or persisting anything before commit.
func (cp *Checkpoint) CloneForPoll(compact bool) Checkpoint {
	next := *cp
	next.seenGUIDs = maps.Clone(cp.seenGUIDs)
	if !compact || len(cp.SeenIDs) == 0 {
		next.SeenIDs = maps.Clone(cp.SeenIDs)
		return next
	}
	next.SeenIDs = NewSeenIDs()
	for id, at := range cp.SeenIDs {
		next.AddSeenID(id, at)
	}
	return next
}

// SeenIDCount returns the number of keys across both representations.
func (cp *Checkpoint) SeenIDCount() int { return len(cp.SeenIDs) + len(cp.seenGUIDs) }

// HasSeenID checks both representations, without normalising the identity.
func (cp *Checkpoint) HasSeenID(id string) bool {
	if cp.SeenIDs.Has(id) {
		return true
	}
	if len(cp.seenGUIDs) != 0 {
		if key, ok := parseCanonicalGUID(id); ok {
			_, found := cp.seenGUIDs[key]
			return found
		}
	}
	return false
}

// AddSeenID records a plain log poll's key and event time, compacting it if
// doing so is lossless. A polling path with non-replayable side effects must
// use SeenIDs.Add instead: a released binary ignores the compact field.
func (cp *Checkpoint) AddSeenID(id string, at time.Time) {
	if key, ok := parseCanonicalGUID(id); ok {
		// UnixNano is undefined outside its representable range. Check that
		// converting back gives the same instant before discarding at.
		ns := at.UnixNano()
		if time.Unix(0, ns).Equal(at) {
			if cp.seenGUIDs == nil {
				cp.seenGUIDs = make(seenGUIDs)
			}
			delete(cp.SeenIDs, id)
			cp.seenGUIDs[key] = ns
			return
		}
		delete(cp.seenGUIDs, key)
	}
	if cp.SeenIDs == nil {
		cp.SeenIDs = NewSeenIDs()
	}
	cp.SeenIDs.Add(id, at)
}

func (s seenGUIDs) evict(horizon time.Time) {
	if len(s) == 0 {
		return
	}
	// The horizon need not itself be representable in Unix nanoseconds.
	if cut := horizon.UnixNano(); time.Unix(0, cut).Equal(horizon) {
		for key, at := range s {
			if at < cut {
				delete(s, key)
			}
		}
		return
	}
	for key, at := range s {
		if time.Unix(0, at).Before(horizon) {
			delete(s, key)
		}
	}
}

func parseCanonicalGUID(id string) ([16]byte, bool) {
	var key [16]byte
	if len(id) != 36 {
		return key, false
	}
	n := 0
	for i := range len(id) {
		c := id[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return key, false
			}
			continue
		}
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c = c - 'a' + 10
		default:
			return key, false
		}
		key[n/2] = key[n/2]<<4 | c
		n++
	}
	return key, true
}

const packedGUIDEntryBytes = 24

// checkpointFile extends the released JSON envelope. seen_guids_v1 contains
// base64-encoded records: full GUID bytes then signed big-endian Unix nanos.
// Leave seen_ids readable by released binaries. Downgrading a plain log poll
// can replay compacted GUID records in its overlap, but keeps the watermark
// and non-GUID keys. Do not repurpose or remove the released fields.
type checkpointFile struct {
	*Checkpoint
	SeenGUIDsV1 []byte `json:"seen_guids_v1,omitempty"`
}

func (s seenGUIDs) pack() []byte {
	data := make([]byte, len(s)*packedGUIDEntryBytes)
	offset := 0
	for key, at := range s {
		copy(data[offset:], key[:])
		binary.BigEndian.PutUint64(data[offset+16:], uint64(at)) //nolint:gosec // preserve the signed bit pattern
		offset += packedGUIDEntryBytes
	}
	return data
}

func unpackGUIDs(data []byte) (seenGUIDs, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data)%packedGUIDEntryBytes != 0 {
		return nil, fmt.Errorf("invalid seen_guids_v1 length: %d bytes", len(data))
	}
	s := make(seenGUIDs, len(data)/packedGUIDEntryBytes)
	for offset := 0; offset < len(data); offset += packedGUIDEntryBytes {
		key := [16]byte(data[offset : offset+16])
		if _, exists := s[key]; exists {
			return nil, fmt.Errorf("duplicate key in seen_guids_v1")
		}
		s[key] = int64(binary.BigEndian.Uint64(data[offset+16:])) //nolint:gosec // restore the signed bit pattern
	}
	return s, nil
}
