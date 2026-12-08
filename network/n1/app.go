// The local ABCI adapter delegates execution and application hashing to the persistent Rust worker.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtcrypto "github.com/cometbft/cometbft/proto/tendermint/crypto"
)

const maxTx = 1048580
const maxBlock = 2 << 20
const maxTxs = 16
const maxSnapshot = 32 << 20
const maxFrame = 2*maxSnapshot + 4096

type worker struct {
	mu  sync.Mutex
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func launch(binary, store, inputs, anchor string) (*worker, error) {
	cmd := exec.Command(binary, "worker", store, inputs, anchor)
	cmd.Stderr = os.Stderr
	stdin, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	return &worker{cmd: cmd, in: stdin, out: bufio.NewReaderSize(stdout, 64<<10)}, nil
}
func (w *worker) close() { _ = w.in.Close(); _ = w.cmd.Wait() }

type answer struct {
	Height                           int64
	Root, Genesis, Chain, Data, Code string
	Codes                            []string
}

func (w *worker) call(op string, m map[string]any) (answer, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var a answer
	if m == nil {
		m = map[string]any{}
	}
	m["op"] = op
	if e := json.NewEncoder(w.in).Encode(m); e != nil {
		return a, e
	}
	var line []byte
	for {
		part, e := w.out.ReadSlice('\n')
		if len(line)+len(part) > maxFrame {
			return a, errors.New("worker response exceeds bound")
		}
		line = append(line, part...)
		if e == bufio.ErrBufferFull {
			continue
		}
		if e != nil {
			return a, e
		}
		break
	}
	var v struct {
		OK    *answer
		Error string
	}
	if e := json.Unmarshal(line, &v); e != nil {
		return a, e
	}
	if v.Error != "" {
		return a, errors.New(v.Error)
	}
	if v.OK == nil {
		return a, errors.New("missing Rust response")
	}
	return *v.OK, nil
}

type bootstrap struct {
	Genesis string `json:"genesis"`
	Chain   string `json:"chain"`
	ChainID string `json:"chain_id"`
	AppHash string `json:"app_hash"`
}
type app struct {
	abci.BaseApplication
	w       *worker
	initial bootstrap
	snaps   snapshotStore
}

func validFrame(b []byte) bool {
	if len(b) < 6 || len(b) > maxTx {
		return false
	}
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return n > 0 && n <= 131072 && int(n) < len(b)-4
}
func (a *app) Info(_ context.Context, _ *abci.RequestInfo) (*abci.ResponseInfo, error) {
	v, e := a.w.call("info", nil)
	if e != nil {
		return nil, e
	}
	h, e := hex.DecodeString(v.Root)
	if e != nil {
		return nil, e
	}
	return &abci.ResponseInfo{Data: "aevotum-n1", Version: "1", AppVersion: 1, LastBlockHeight: v.Height, LastBlockAppHash: h}, nil
}
func (a *app) InitChain(_ context.Context, r *abci.RequestInitChain) (*abci.ResponseInitChain, error) {
	var g bootstrap
	if e := json.Unmarshal(r.AppStateBytes, &g); e != nil {
		return nil, e
	}
	if g != a.initial || g.ChainID != r.ChainId || r.InitialHeight != 1 {
		return nil, errors.New("genesis context disagrees with local application")
	}
	root, e := hex.DecodeString(g.AppHash)
	return &abci.ResponseInitChain{AppHash: root}, e
}
func (a *app) CheckTx(_ context.Context, r *abci.RequestCheckTx) (*abci.ResponseCheckTx, error) {
	if !validFrame(r.Tx) {
		return &abci.ResponseCheckTx{Code: 1, Log: "INVALID_TX_FRAME"}, nil
	}
	v, e := a.w.call("check", map[string]any{"tx": hex.EncodeToString(r.Tx)})
	if e != nil {
		return nil, e
	}
	if v.Code != "OK" {
		return &abci.ResponseCheckTx{Code: 2, Log: v.Code}, nil
	}
	return &abci.ResponseCheckTx{}, nil
}
func (a *app) PrepareProposal(_ context.Context, r *abci.RequestPrepareProposal) (*abci.ResponsePrepareProposal, error) {
	var txs [][]byte
	var total int64
	for _, b := range r.Txs {
		n := int64(len(b))
		if len(txs) == maxTxs {
			break
		}
		if validFrame(b) && total+n <= maxBlock && total+n <= r.MaxTxBytes {
			txs = append(txs, b)
			total += n
		}
	}
	return &abci.ResponsePrepareProposal{Txs: txs}, nil
}
func admissible(txs [][]byte) bool {
	if len(txs) > maxTxs {
		return false
	}
	total := 0
	for _, tx := range txs {
		total += len(tx)
		if !validFrame(tx) || total > maxBlock {
			return false
		}
	}
	return true
}
func (a *app) ProcessProposal(_ context.Context, r *abci.RequestProcessProposal) (*abci.ResponseProcessProposal, error) {
	s := abci.ResponseProcessProposal_ACCEPT
	if !admissible(r.Txs) {
		s = abci.ResponseProcessProposal_REJECT
	}
	return &abci.ResponseProcessProposal{Status: s}, nil
}
func (a *app) FinalizeBlock(_ context.Context, r *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	if !admissible(r.Txs) {
		return nil, errors.New("inadmissible finalized block")
	}
	txs := make([]string, len(r.Txs))
	for i, tx := range r.Txs {
		txs[i] = hex.EncodeToString(tx)
	}
	v, e := a.w.call("finalize", map[string]any{"height": r.Height, "txs": txs})
	if e != nil {
		return nil, e
	}
	root, e := hex.DecodeString(v.Root)
	if e != nil || len(root) != 32 || len(v.Codes) != len(txs) {
		return nil, errors.New("invalid execution response")
	}
	results := make([]*abci.ExecTxResult, len(txs))
	for i, c := range v.Codes {
		results[i] = &abci.ExecTxResult{Log: c}
		if c != "OK" {
			results[i].Code = 2
		}
	}
	return &abci.ResponseFinalizeBlock{TxResults: results, AppHash: root}, nil
}
func (a *app) Commit(_ context.Context, _ *abci.RequestCommit) (*abci.ResponseCommit, error) {
	_, e := a.w.call("commit", nil)
	if e != nil {
		return nil, e
	}
	v, e := a.w.call("info", nil)
	if e != nil {
		return nil, e
	}
	if v.Height%5 == 0 {
		if e = a.capture(); e != nil {
			return nil, e
		}
	}
	return &abci.ResponseCommit{}, nil
}
func (a *app) Query(_ context.Context, r *abci.RequestQuery) (*abci.ResponseQuery, error) {
	if r.Path != "/n1" || !r.Prove || r.Height < 1 || len(r.Data) > 128 {
		return &abci.ResponseQuery{Code: 1, Log: "EXPLICIT_HEIGHT_QUERY_AND_PROOF_REQUIRED"}, nil
	}
	v, e := a.w.call("query", map[string]any{"key": string(r.Data), "height": r.Height})
	if e != nil {
		return &abci.ResponseQuery{Code: 1, Log: "QUERY_REJECTED"}, nil
	}
	b, e := hex.DecodeString(v.Data)
	if e != nil || len(b) > 26000 {
		return nil, fmt.Errorf("invalid proof from worker")
	}
	op := cmtcrypto.ProofOp{Type: "aevotum/n1/v1", Key: bytes.Clone(r.Data), Data: b}
	return &abci.ResponseQuery{Height: r.Height, Key: r.Data, ProofOps: &cmtcrypto.ProofOps{Ops: []cmtcrypto.ProofOp{op}}}, nil
}
