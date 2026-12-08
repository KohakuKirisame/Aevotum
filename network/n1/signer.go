package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/cometbft/cometbft/privval"
	proto "github.com/cometbft/cometbft/proto/tendermint/types"
)

// The engine persists its native anti-double-sign state first. This second
// watermark lives outside the replaceable application/block data directory.
// Restoring both copies requires an independently checked operator backup.
type watermark struct {
	Network string `json:"network"`
	Address string `json:"address"`
	Height  int64  `json:"height"`
	Round   int32  `json:"round"`
	Step    int8   `json:"step"`
	Signed  string `json:"signed_state_sha256"`
}

func mark(p *privval.FilePV, chain string) (watermark, error) {
	pk, e := p.GetPubKey()
	if e != nil {
		return watermark{}, e
	}
	s := p.LastSignState
	raw, e := json.Marshal(s)
	if e != nil {
		return watermark{}, e
	}
	hash := sha256.Sum256(raw)
	return watermark{chain, hex.EncodeToString(pk.Address()), s.Height, s.Round, s.Step, hex.EncodeToString(hash[:])}, nil
}
func (m watermark) compare(n watermark) int {
	return cmp.Or(cmp.Compare(m.Height, n.Height), cmp.Compare(m.Round, n.Round), cmp.Compare(m.Step, n.Step))
}
func persistMark(path string, m watermark) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".signer-watermark-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = json.NewEncoder(f).Encode(m); e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e != nil {
		return e
	}
	if c != nil {
		return c
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

type fencedSigner struct {
	*privval.FilePV
	mu          sync.Mutex
	chain, path string
	highest     watermark
}

func fenced(p *privval.FilePV, chain, path string) (*fencedSigner, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("missing or unprotected signer watermark")
	}
	b, e := file(path, 4096)
	if e != nil {
		return nil, e
	}
	s := &fencedSigner{FilePV: p, chain: chain, path: path}
	if e = decode(b, &s.highest); e != nil {
		return nil, e
	}
	if e = s.advance(); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *fencedSigner) advance() error {
	now, e := mark(s.FilePV, s.chain)
	if e != nil {
		return e
	}
	if now.Network != s.highest.Network || now.Address != s.highest.Address || now.compare(s.highest) < 0 || (now.compare(s.highest) == 0 && now.Signed != s.highest.Signed) {
		return errors.New("signer watermark rollback or conflict")
	}
	if now != s.highest {
		if e = persistMark(s.path, now); e != nil {
			return e
		}
		s.highest = now
	}
	return nil
}
func (s *fencedSigner) SignVote(chain string, v *proto.Vote) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if chain != s.chain {
		return errors.New("signer chain mismatch")
	}
	if e := s.FilePV.SignVote(chain, v); e != nil {
		return e
	}
	return s.advance()
}
func (s *fencedSigner) SignProposal(chain string, p *proto.Proposal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if chain != s.chain {
		return errors.New("signer chain mismatch")
	}
	if e := s.FilePV.SignProposal(chain, p); e != nil {
		return e
	}
	return s.advance()
}
