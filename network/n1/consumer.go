package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type finalityReport struct {
	Profile     string          `json:"profile"`
	Checkpoint  checkpoint      `json:"checkpoint"`
	Application json.RawMessage `json:"application"`
}

func verifyFile(rust, genesis, anchor, number, key, path string) (*finalityReport, []byte, error) {
	l, e := newLight(genesis, anchor)
	if e != nil {
		return nil, nil, e
	}
	h, e := height(number)
	if e != nil {
		return nil, nil, e
	}
	raw, e := file(path, bundleLimit)
	if e != nil {
		return nil, nil, e
	}
	var b bundle
	if e = decode(raw, &b); e != nil {
		return nil, nil, e
	}
	if b.Profile != "n1-proof-bundle-v1" || h > 65536 || len(key) > 128 || key != b.Query || h != b.Height || int64(len(b.Headers)) != h+1-l.pin.Height || len(b.Headers) > maxHeaders || len(b.Proof) > 26000 {
		return nil, nil, errors.New("unexpected query, proof length or header span")
	}
	for _, head := range b.Headers {
		if e = l.advance(head); e != nil {
			return nil, nil, e
		}
	}
	dir, e := os.MkdirTemp("", "aevotum-n1-proof-")
	if e != nil {
		return nil, nil, e
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "proof")
	if e = os.WriteFile(p, b.Proof, 0600); e != nil {
		return nil, nil, e
	}
	cmd := exec.Command(rust, "verify", strconv.FormatInt(l.pin.Height, 10), l.pin.AppHash, number, key, p)
	cmd.Stderr = os.Stderr
	result, e := cmd.Output()
	if e != nil {
		return nil, nil, errors.New("application proof rejected")
	}
	if !json.Valid(result) {
		return nil, nil, errors.New("invalid application decoder output")
	}
	return &finalityReport{"n1-comet-finality-v1", l.pin, json.RawMessage(result)}, b.Proof, nil
}
func walletProof(args []string) error {
	id, e := hex.DecodeString(args[5])
	if e != nil || len(id) != 48 || hex.EncodeToString(id) != args[5] {
		return errors.New("invalid subject")
	}
	meta, m, e := verifyFile(args[1], args[2], args[3], args[4], "meta", args[6])
	if e != nil {
		return e
	}
	account, a, e := verifyFile(args[1], args[2], args[3], args[4], "account/"+args[5], args[7])
	if e != nil {
		return e
	}
	if account.Checkpoint.BlockHash != meta.Checkpoint.BlockHash || account.Checkpoint.AppHash != meta.Checkpoint.AppHash {
		return errors.New("conflicting headers for wallet proofs")
	}
	out := map[string]string{"meta_proof": hex.EncodeToString(m), "account_proof": hex.EncodeToString(a)}
	if len(args) == 10 {
		b, e := file(args[9], 131072)
		if e != nil {
			return e
		}
		out["authority_intent"] = hex.EncodeToString(b)
	}
	return jsonFile(args[8], out)
}
func submit(origin, txPath string) error {
	r, e := endpoint(origin)
	if e != nil {
		return e
	}
	tx, e := file(txPath, maxTx)
	if e != nil {
		return e
	}
	if !validFrame(tx) {
		return errors.New("invalid transaction frame")
	}
	raw, e := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "broadcast_tx_sync", "params": map[string][]byte{"tx": tx}})
	if e != nil {
		return e
	}
	response, e := r.c.Post(r.base.String(), "application/json", bytes.NewReader(raw))
	if e != nil {
		return e
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("RPC HTTP %d", response.StatusCode)
	}
	data, e := limited(response.Body, 65536)
	if e != nil {
		return e
	}
	if e = strict(data); e != nil {
		return e
	}
	var answer struct {
		Result *struct {
			Code uint32
			Hash string
			Log  string
		}
		Error json.RawMessage
	}
	if e = json.Unmarshal(data, &answer); e != nil || answer.Result == nil || (len(answer.Error) > 0 && string(answer.Error) != "null") {
		return errors.New("RPC admission unavailable")
	}
	if answer.Result.Code != 0 {
		return fmt.Errorf("check_tx rejected with code %d", answer.Result.Code)
	}
	// This only reports local mempool admission. Use verify-tx for authenticated inclusion.
	h, e := hex.DecodeString(answer.Result.Hash)
	if e != nil || len(h) != 32 {
		return errors.New("invalid transaction hash")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"stage": "check_tx", "admission": "accepted", "rpc_tx_hash": strings.ToUpper(hex.EncodeToString(h))})
}
