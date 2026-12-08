// The root of trust is a separately obtained genesis or a previously verified checkpoint.
// Network responses and archived bundles remain untrusted through the last proof check.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

const maxHeaders = 4096
const bundleLimit = 16 << 20
const trustPeriod = 7 * 24 * time.Hour
const clockDrift = 30 * time.Second

type checkpoint struct {
	Profile    string        `json:"profile"`
	Network    string        `json:"network"`
	Chain      string        `json:"chain_id"`
	Genesis    string        `json:"genesis"`
	GenesisSHA string        `json:"genesis_sha256"`
	Height     int64         `json:"header_height,string"`
	BlockHash  string        `json:"block_hash"`
	ID         types.BlockID `json:"block_id"`
	Time       time.Time     `json:"time"`
	AppHash    string        `json:"app_hash"`
}
type bundle struct {
	Profile string            `json:"profile"`
	Height  int64             `json:"state_height,string"`
	Query   string            `json:"query"`
	Headers []json.RawMessage `json:"headers"`
	Proof   []byte            `json:"application_proof"`
}

// Reject duplicate fields and excessive nesting before interpreting signed RPC records.
func strict(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth >= 40 {
			return errors.New("JSON depth")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				s = strings.ToLower(s)
				if !ok || seen[s] {
					return errors.New("duplicate JSON field")
				}
				seen[s] = true
				if e = value(depth + 1); e != nil {
					return e
				}
			}
			_, e = d.Token()
		case json.Delim('['):
			for d.More() {
				if e = value(depth + 1); e != nil {
					return e
				}
			}
			_, e = d.Token()
		}
		return e
	}
	if e := value(0); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func decode(raw []byte, x any) error {
	if e := strict(raw); e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(x)
}

type light struct {
	doc  *types.GenesisDoc
	vals *types.ValidatorSet
	pin  checkpoint
	now  time.Time
}

func newLight(genesis, anchor string) (*light, error) {
	doc, sha, e := trustedGenesis(genesis)
	if e != nil {
		return nil, e
	}
	var g bootstrap
	if e = json.Unmarshal(doc.AppState, &g); e != nil {
		return nil, e
	}
	vals := make([]*types.Validator, 0, 4)
	for _, v := range doc.Validators {
		vals = append(vals, types.NewValidator(v.PubKey, v.Power))
	}
	orig := checkpoint{Profile: "n1-checkpoint-v1", Network: g.ChainID, Chain: g.Chain, Genesis: g.Genesis, GenesisSHA: sha, Time: doc.GenesisTime, AppHash: g.AppHash}
	pin := orig
	if anchor != "genesis" {
		raw, e := file(anchor, 8192)
		if e != nil {
			return nil, e
		}
		if e = decode(raw, &pin); e != nil {
			return nil, e
		}
		apphash, e := hex.DecodeString(pin.AppHash)
		if e != nil || len(apphash) != 32 || pin.GenesisSHA != sha || pin.Network != g.ChainID || pin.Chain != g.Chain || pin.Genesis != g.Genesis || pin.Height < 1 || pin.Profile != orig.Profile || pin.ID.ValidateBasic() != nil || !pin.ID.IsComplete() || hex.EncodeToString(pin.ID.Hash) != pin.BlockHash {
			return nil, errors.New("invalid trusted checkpoint")
		}
	}
	now := time.Now().UTC()
	if pin.Time.IsZero() || pin.Time.After(now.Add(clockDrift)) || !now.Before(pin.Time.Add(trustPeriod)) {
		return nil, errors.New("trusted checkpoint expired or in the future")
	}
	return &light{doc: doc, vals: types.NewValidatorSet(vals), pin: pin, now: now}, nil
}
func (l *light) advance(raw json.RawMessage) error {
	if len(raw) > 48<<10 {
		return errors.New("header bound")
	}
	if e := strict(raw); e != nil {
		return e
	}
	var sh types.SignedHeader
	if e := cmtjson.Unmarshal(raw, &sh); e != nil {
		return e
	}
	if sh.Header == nil || sh.Commit == nil || len(sh.Commit.Signatures) != 4 {
		return errors.New("fixed-roster commit required")
	}
	if e := sh.ValidateBasic(l.pin.Network); e != nil {
		return e
	}
	h := sh.Header
	if h.Height != l.pin.Height+1 || !h.LastBlockID.Equals(l.pin.ID) || len(h.AppHash) != 32 || !bytes.Equal(h.ValidatorsHash, l.vals.Hash()) || !bytes.Equal(h.NextValidatorsHash, l.vals.Hash()) {
		return errors.New("broken header linkage, height or validator set")
	}
	if !l.now.Before(l.pin.Time.Add(trustPeriod)) || h.Time.After(l.now.Add(clockDrift)) {
		return errors.New("header outside trust window")
	}
	if l.pin.Height == 0 {
		if !h.Time.Equal(l.doc.GenesisTime) || hex.EncodeToString(h.AppHash) != l.pin.AppHash {
			return errors.New("wrong initial header")
		}
	} else if !h.Time.After(l.pin.Time) {
		return errors.New("non-increasing block time")
	}
	if e := l.vals.VerifyCommit(l.pin.Network, sh.Commit.BlockID, h.Height, sh.Commit); e != nil {
		return fmt.Errorf("commit: %w", e)
	}
	l.pin.Height = h.Height
	l.pin.ID = sh.Commit.BlockID
	l.pin.BlockHash = hex.EncodeToString(h.Hash())
	l.pin.Time = h.Time
	l.pin.AppHash = hex.EncodeToString(h.AppHash)
	return nil
}
func height(s string) (int64, error) {
	h, e := strconv.ParseInt(s, 10, 64)
	if e != nil || h < 1 || h > 65537 || strconv.FormatInt(h, 10) != s {
		return 0, errors.New("invalid N1 height")
	}
	return h, nil
}

type remote struct {
	base *url.URL
	c    *http.Client
}

func endpoint(raw string) (*remote, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid RPC origin")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("HTTPS or numeric loopback HTTP required")
	}
	return &remote{u, &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("RPC redirect") }}}, nil
}
func (r *remote) get(path string, q url.Values, limit int64) (json.RawMessage, error) {
	u := *r.base
	u.Path = "/" + path
	u.RawQuery = q.Encode()
	res, e := r.c.Get(u.String())
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("RPC HTTP %d", res.StatusCode)
	}
	raw, e := limited(res.Body, limit)
	if e != nil {
		return nil, e
	}
	if e = strict(raw); e != nil {
		return nil, e
	}
	var v struct {
		Result json.RawMessage
		Error  json.RawMessage
	}
	if e = json.Unmarshal(raw, &v); e != nil || len(v.Result) == 0 || (len(v.Error) > 0 && string(v.Error) != "null") {
		return nil, errors.New("RPC returned an error")
	}
	return v.Result, nil
}
func (r *remote) headers(l *light, target int64) ([]json.RawMessage, error) {
	if target < l.pin.Height || target-l.pin.Height > maxHeaders {
		return nil, errors.New("header span outside profile; use a newer independent checkpoint")
	}
	rows := make([]json.RawMessage, 0, target-l.pin.Height)
	for l.pin.Height < target {
		raw, e := r.get("commit", url.Values{"height": {strconv.FormatInt(l.pin.Height+1, 10)}}, 64<<10)
		if e != nil {
			return nil, e
		}
		var v struct {
			Header json.RawMessage `json:"signed_header"`
		}
		if e = json.Unmarshal(raw, &v); e != nil {
			return nil, e
		}
		if e = l.advance(v.Header); e != nil {
			return nil, e
		}
		rows = append(rows, v.Header)
	}
	return rows, nil
}
func (r *remote) proof(h int64, k string) ([]byte, error) {
	raw, e := r.get("abci_query", url.Values{"path": {`"/n1"`}, "data": {"0x" + hex.EncodeToString([]byte(k))}, "height": {strconv.FormatInt(h, 10)}, "prove": {"true"}}, 64<<10)
	if e != nil {
		return nil, e
	}
	var v coretypes.ResultABCIQuery
	if e = cmtjson.Unmarshal(raw, &v); e != nil {
		return nil, e
	}
	a := v.Response
	if a.Code != 0 || a.Height != h || !bytes.Equal(a.Key, []byte(k)) || a.ProofOps == nil || len(a.ProofOps.Ops) != 1 {
		return nil, errors.New("query or proof unavailable")
	}
	p := a.ProofOps.Ops[0]
	if p.Type != "aevotum/n1/v1" || !bytes.Equal(p.Key, a.Key) || len(p.Data) > 26000 {
		return nil, errors.New("invalid proof operation")
	}
	return p.Data, nil
}
func jsonFile(path string, v any) error {
	data, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return newFile(path, append(data, '\n'))
}
func writeBundle(path string, b *bundle) error {
	raw, e := json.Marshal(b)
	if e != nil {
		return e
	}
	if len(raw) > bundleLimit {
		return errors.New("bundle size exceeds profile")
	}
	return newFile(path, append(raw, '\n'))
}
func clientCommand(args []string) error {
	if len(args) == 3 && args[0] == "wallet-checkpoint" {
		raw, e := file(args[1], 8192)
		if e != nil {
			return e
		}
		var pin checkpoint
		if e = decode(raw, &pin); e != nil {
			return e
		}
		if pin.Profile != "n1-checkpoint-v1" || pin.Height < 2 {
			return errors.New("independent verified header checkpoint required")
		}
		return jsonFile(args[2], map[string]string{"network": pin.Network, "chain_id": pin.Chain, "genesis": pin.Genesis, "header_height": strconv.FormatInt(pin.Height, 10), "app_hash": pin.AppHash})
	}
	if (len(args) == 6 && args[0] == "pin") || (len(args) == 7 && args[0] == "fetch") {
		rpc, e := endpoint(args[1])
		if e != nil {
			return e
		}
		l, e := newLight(args[2], args[3])
		if e != nil {
			return e
		}
		h, e := height(args[4])
		if e != nil {
			return e
		}
		if args[0] == "pin" {
			_, e = rpc.headers(l, h)
			if e != nil {
				return e
			}
			return jsonFile(args[5], l.pin)
		}
		k := args[5]
		if len(k) > 128 || h > 65536 {
			return errors.New("query outside profile")
		}
		rows, e := rpc.headers(l, h+1)
		if e != nil {
			return e
		}
		p, e := rpc.proof(h, k)
		if e != nil {
			return e
		}
		return writeBundle(args[6], &bundle{Profile: "n1-proof-bundle-v1", Height: h, Query: k, Headers: rows, Proof: p})
	}
	if len(args) == 7 && args[0] == "verify" {
		report, _, err := verifyFile(args[1], args[2], args[3], args[4], args[5], args[6])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(report)
	}
	if len(args) == 8 && args[0] == "verify-tx" {
		report, _, err := verifyFile(args[1], args[2], args[3], args[4], "receipt/"+args[5], args[6])
		if err != nil {
			return err
		}
		id, err := exec.Command(args[1], "tx-id", args[7]).Output()
		if err != nil {
			return errors.New("invalid transaction file")
		}
		var proof struct {
			Present bool
			Value   struct{ Transaction string }
		}
		if err = json.Unmarshal(report.Application, &proof); err != nil || !proof.Present || strings.TrimSpace(string(id)) != proof.Value.Transaction {
			return errors.New("receipt belongs to another transaction")
		}
		return json.NewEncoder(os.Stdout).Encode(report)
	}
	if (len(args) == 9 || len(args) == 10) && args[0] == "wallet-proof" {
		return walletProof(args)
	}
	if len(args) == 3 && args[0] == "submit" {
		return submit(args[1], args[2])
	}
	return errors.New("usage: n1-comet init DIR RUSTBIN INPUTS BASEPORT [relay] | start NODEHOME RUSTBIN INPUTS | pin RPC GENESIS ANCHOR_OR_genesis HEADER_HEIGHT NEW_ANCHOR | fetch RPC GENESIS ANCHOR_OR_genesis STATE_HEIGHT QUERY NEW_BUNDLE | verify RUSTBIN GENESIS ANCHOR_OR_genesis STATE_HEIGHT QUERY BUNDLE | verify-tx RUSTBIN GENESIS ANCHOR HEIGHT INDEX BUNDLE TX | wallet-proof RUSTBIN GENESIS ANCHOR HEIGHT SUBJECT META_BUNDLE ACCOUNT_BUNDLE OUT.avproof [AUTHORITY_INTENT.cbor] | wallet-checkpoint INDEPENDENT_PIN NEW_FILE | submit RPC SIGNED_TX")
}
