package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	abci "github.com/cometbft/cometbft/abci/types"
	"testing"
)

func TestManifestAuthenticatesLengthAndEveryChunk(t *testing.T) {
	b := make([]byte, chunkSize+17)
	for i := range b {
		b[i] = byte(i)
	}
	root := bytes.Repeat([]byte{7}, 32)
	sum := sha256.Sum256(b)
	h := abci.Snapshot{Height: 5, Format: 1, Chunks: 2, Hash: sum[:], Metadata: chunkManifest(b, root)}
	if !validManifest(&h, root) || validManifest(&h, make([]byte, 32)) {
		t.Fatal("manifest context")
	}
	a := app{}
	a.snaps.incoming = &incoming{head: h, root: root, chunks: make([][]byte, 2)}
	res, e := a.ApplySnapshotChunk(context.Background(), &abci.RequestApplySnapshotChunk{Index: 1, Chunk: b[chunkSize:]})
	if e != nil || res.Result != abci.ResponseApplySnapshotChunk_ACCEPT || a.snaps.incoming.size != 17 {
		t.Fatal("out-of-order tail was not saved")
	}
	first := bytes.Clone(b[:chunkSize])
	first[0] ^= 1
	res, e = a.ApplySnapshotChunk(context.Background(), &abci.RequestApplySnapshotChunk{Index: 0, Chunk: first})
	if e != nil || res.Result != abci.ResponseApplySnapshotChunk_REJECT_SNAPSHOT || a.snaps.incoming != nil {
		t.Fatal("corrupt chunk admitted")
	}
	h.Metadata = h.Metadata[:len(h.Metadata)-1]
	if validManifest(&h, root) {
		t.Fatal("truncated hash list")
	}
}
func TestRPCEnvelopeRejectsAmbiguousFields(t *testing.T) {
	for _, s := range []string{`{"height":1,"height":2}`, `{"value":{"Root":"A","root":"B"}}`, `[] {}`, string(bytes.Repeat([]byte("["), 41)) + string(bytes.Repeat([]byte("]"), 41))} {
		if strict([]byte(s)) == nil {
			t.Fatal(s)
		}
	}
	if strict([]byte(`{"a":[1,{"b":2}]}`)) != nil {
		t.Fatal("valid response")
	}
}
