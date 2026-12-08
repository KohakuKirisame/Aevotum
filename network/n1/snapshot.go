package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	abci "github.com/cometbft/cometbft/abci/types"
	"sync"
)

const chunkSize = 256 << 10

type image struct {
	info abci.Snapshot
	data []byte
}
type incoming struct {
	head   abci.Snapshot
	root   []byte
	chunks [][]byte
	size   int
}
type snapshotStore struct {
	mu       sync.Mutex
	list     []image
	incoming *incoming
}

// Metadata binds the declared total and each fixed-size chunk to this offered image.
func chunkManifest(data, root []byte) []byte {
	n := (len(data) + chunkSize - 1) / chunkSize
	m := make([]byte, 40, 40+n*sha256.Size)
	copy(m, []byte("N1C1"))
	binary.BigEndian.PutUint32(m[4:8], uint32(len(data)))
	copy(m[8:40], root)
	for i := 0; i < len(data); i += chunkSize {
		h := sha256.Sum256(data[i:min(i+chunkSize, len(data))])
		m = append(m, h[:]...)
	}
	return m
}
func validManifest(s *abci.Snapshot, root []byte) bool {
	if s == nil || s.Chunks < 1 || s.Chunks > maxSnapshot/chunkSize || len(root) != 32 || len(s.Metadata) != 40+int(s.Chunks)*sha256.Size {
		return false
	}
	m := s.Metadata
	size := int(binary.BigEndian.Uint32(m[4:8]))
	return bytes.Equal(m[:4], []byte("N1C1")) && bytes.Equal(m[8:40], root) && size > 0 && size <= maxSnapshot && (size+chunkSize-1)/chunkSize == int(s.Chunks)
}
func (a *app) capture() error {
	v, e := a.w.call("snapshot", nil)
	if e != nil {
		return e
	}
	data, e := hex.DecodeString(v.Data)
	if e != nil || len(data) == 0 || len(data) > maxSnapshot {
		return errors.New("invalid snapshot")
	}
	d := sha256.Sum256(data)
	n := (len(data) + chunkSize - 1) / chunkSize
	root, e := hex.DecodeString(v.Root)
	if e != nil || len(root) != 32 {
		return errors.New("invalid snapshot root")
	}
	im := image{abci.Snapshot{Height: uint64(v.Height), Format: 1, Chunks: uint32(n), Hash: d[:], Metadata: chunkManifest(data, root)}, data}
	s := &a.snaps
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, im)
	if len(s.list) > 4 {
		s.list = s.list[1:]
	}
	return nil
}
func (a *app) ListSnapshots(context.Context, *abci.RequestListSnapshots) (*abci.ResponseListSnapshots, error) {
	s := &a.snaps
	s.mu.Lock()
	defer s.mu.Unlock()
	r := &abci.ResponseListSnapshots{}
	for i := len(s.list) - 1; i >= 0; i-- {
		im := s.list[i].info
		r.Snapshots = append(r.Snapshots, &im)
	}
	return r, nil
}
func (a *app) LoadSnapshotChunk(_ context.Context, q *abci.RequestLoadSnapshotChunk) (*abci.ResponseLoadSnapshotChunk, error) {
	s := &a.snaps
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, im := range s.list {
		if im.info.Height == q.Height && im.info.Format == q.Format && q.Chunk < im.info.Chunks {
			start := int(q.Chunk) * chunkSize
			end := min(start+chunkSize, len(im.data))
			return &abci.ResponseLoadSnapshotChunk{Chunk: im.data[start:end]}, nil
		}
	}
	return &abci.ResponseLoadSnapshotChunk{}, nil
}
func (a *app) OfferSnapshot(_ context.Context, q *abci.RequestOfferSnapshot) (*abci.ResponseOfferSnapshot, error) {
	h := q.Snapshot
	s := &a.snaps
	s.mu.Lock()
	defer s.mu.Unlock()
	s.incoming = nil
	if h == nil || h.Format != 1 || h.Height == 0 || h.Height > 65536 || h.Chunks < 1 || h.Chunks > maxSnapshot/chunkSize || len(h.Hash) != sha256.Size || !validManifest(h, q.AppHash) {
		return &abci.ResponseOfferSnapshot{Result: abci.ResponseOfferSnapshot_REJECT}, nil
	}
	v, e := a.w.call("info", nil)
	if e != nil {
		return nil, e
	}
	if v.Height != 0 {
		return &abci.ResponseOfferSnapshot{Result: abci.ResponseOfferSnapshot_ABORT}, nil
	}
	s.incoming = &incoming{head: *h, root: bytes.Clone(q.AppHash), chunks: make([][]byte, int(h.Chunks))}
	return &abci.ResponseOfferSnapshot{Result: abci.ResponseOfferSnapshot_ACCEPT}, nil
}
func (a *app) ApplySnapshotChunk(_ context.Context, q *abci.RequestApplySnapshotChunk) (*abci.ResponseApplySnapshotChunk, error) {
	s := &a.snaps
	s.mu.Lock()
	defer s.mu.Unlock()
	im := s.incoming
	reject := func() (*abci.ResponseApplySnapshotChunk, error) {
		s.incoming = nil
		return &abci.ResponseApplySnapshotChunk{Result: abci.ResponseApplySnapshotChunk_REJECT_SNAPSHOT}, nil
	}
	if im == nil || q.Index >= im.head.Chunks || len(q.Chunk) == 0 || len(q.Chunk) > chunkSize || (q.Index+1 < im.head.Chunks && len(q.Chunk) != chunkSize) {
		return reject()
	}
	offset := 40 + int(q.Index)*sha256.Size
	chunkHash := sha256.Sum256(q.Chunk)
	remaining := int(binary.BigEndian.Uint32(im.head.Metadata[4:8])) - int(q.Index)*chunkSize
	if len(q.Chunk) != min(remaining, chunkSize) || !bytes.Equal(im.head.Metadata[offset:offset+32], chunkHash[:]) {
		return reject()
	}
	if prior := im.chunks[q.Index]; prior != nil {
		if !bytes.Equal(prior, q.Chunk) {
			return reject()
		}
	} else {
		im.chunks[q.Index] = bytes.Clone(q.Chunk)
		im.size += len(q.Chunk)
	}
	if im.size > maxSnapshot {
		return reject()
	}
	for _, b := range im.chunks {
		if b == nil {
			return &abci.ResponseApplySnapshotChunk{Result: abci.ResponseApplySnapshotChunk_ACCEPT}, nil
		}
	}
	data := bytes.Join(im.chunks, nil)
	d := sha256.Sum256(data)
	if !bytes.Equal(d[:], im.head.Hash) {
		return reject()
	}
	_, e := a.w.call("restore", map[string]any{"height": im.head.Height, "root": hex.EncodeToString(im.root), "data": hex.EncodeToString(data)})
	if e != nil {
		return reject()
	}
	s.incoming = nil
	return &abci.ResponseApplySnapshotChunk{Result: abci.ResponseApplySnapshotChunk_ACCEPT}, nil
}
