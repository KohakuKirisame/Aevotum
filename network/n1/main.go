// n1-comet runs the upstream consensus state machine with a local Rust ABCI worker.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	"github.com/cometbft/cometbft/types"
	"github.com/spf13/viper"
)

func limited(r io.Reader, n int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, n+1))
	if int64(len(b)) > n {
		return nil, errors.New("input exceeds bound")
	}
	return b, e
}
func file(path string, n int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() {
		return nil, errors.New("regular file required")
	}
	return limited(f, n)
}
func newFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".aevotum-n1-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e != nil {
		return e
	}
	if c != nil {
		return c
	}
	return os.Link(f.Name(), path)
}
func initialized(g bootstrap) bool {
	chain, e := hex.DecodeString(g.Chain)
	a, e2 := hex.DecodeString(g.Genesis)
	h, e3 := hex.DecodeString(g.AppHash)
	return e == nil && e2 == nil && e3 == nil && len(chain) == 32 && len(a) == 48 && len(h) == 32 && g.ChainID == "aevotum-n1-"+hex.EncodeToString(chain[:16])
}
func initNet(dir, bin, inputs string, base int, relay bool) error {
	if base < 1024 || base > 65500 {
		return errors.New("invalid loopback base port")
	}
	raw, e := exec.Command(bin, "genesis", inputs).Output()
	if e != nil {
		return fmt.Errorf("Rust genesis: %w", e)
	}
	var g bootstrap
	if e = json.Unmarshal(raw, &g); e != nil || !initialized(g) {
		return errors.New("invalid Rust genesis descriptor")
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		return e
	}
	root, _ := hex.DecodeString(g.AppHash)
	state, _ := json.Marshal(g)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 3 << 20
	doc := types.GenesisDoc{GenesisTime: time.Now().UTC(), ChainID: g.ChainID, InitialHeight: 1, ConsensusParams: params, AppState: state, AppHash: root}
	var configs []*cfg.Config
	var ids []p2p.ID
	for i := 0; i < 4; i++ {
		home := filepath.Join(dir, fmt.Sprintf("node%d", i))
		for _, d := range []string{"config", "data"} {
			if e = os.MkdirAll(filepath.Join(home, d), 0700); e != nil {
				return e
			}
		}
		c := cfg.DefaultConfig().SetRoot(home)
		c.Moniker = fmt.Sprintf("research-%d", i)
		c.RPC.ListenAddress = fmt.Sprintf("tcp://127.0.0.1:%d", base+i)
		c.RPC.Unsafe = false
		c.RPC.MaxBodyBytes = 3 << 20
		c.RPC.MaxRequestBatchSize = 8
		c.RPC.MaxOpenConnections = 32
		c.RPC.MaxHeaderBytes = 16 << 10
		c.P2P.MaxNumInboundPeers = 8
		c.P2P.MaxNumOutboundPeers = 0
		c.P2P.ListenAddress = fmt.Sprintf("tcp://127.0.0.1:%d", base+4+i)
		c.P2P.AllowDuplicateIP = true
		c.P2P.AddrBookStrict = false
		c.P2P.PexReactor = false
		c.P2P.PersistentPeersMaxDialPeriod = time.Second
		c.P2P.FlushThrottleTimeout = 10 * time.Millisecond
		c.Mempool.MaxTxBytes = maxTx
		c.Mempool.Size = 256
		c.Mempool.MaxTxsBytes = 16 << 20
		c.Consensus.TimeoutCommit = 500 * time.Millisecond
		c.Consensus.TimeoutPropose = 900 * time.Millisecond
		c.Consensus.TimeoutPrevote = 300 * time.Millisecond
		c.Consensus.TimeoutPrecommit = 300 * time.Millisecond
		c.Instrumentation.Prometheus = false
		pv := privval.GenFilePV(c.PrivValidatorKeyFile(), c.PrivValidatorStateFile())
		pv.Save()
		water, e := mark(pv, g.ChainID)
		if e != nil {
			return e
		}
		if e = persistMark(filepath.Join(home, "config", "signer-watermark.json"), water); e != nil {
			return e
		}
		pk, e := pv.GetPubKey()
		if e != nil {
			return e
		}
		doc.Validators = append(doc.Validators, types.GenesisValidator{Address: pk.Address(), PubKey: pk, Power: 1, Name: c.Moniker})
		nk, e := p2p.LoadOrGenNodeKey(c.NodeKeyFile())
		if e != nil {
			return e
		}
		ids = append(ids, nk.ID())
		configs = append(configs, c)
	}
	if e = doc.ValidateAndComplete(); e != nil {
		return e
	}
	if e = doc.SaveAs(filepath.Join(dir, "genesis.json")); e != nil {
		return e
	}
	for i, c := range configs {
		var peers []string
		for j := i + 1; j < 4; j++ {
			p := base + 4 + j
			if relay {
				p = base + 8 + 4*i + j
			}
			peers = append(peers, fmt.Sprintf("%s@127.0.0.1:%d", ids[j], p))
		}
		c.P2P.PersistentPeers = strings.Join(peers, ",")
		cfg.WriteConfigFile(filepath.Join(c.RootDir, "config", "config.toml"), c)
		if e = doc.SaveAs(c.GenesisFile()); e != nil {
			return e
		}
	}
	fmt.Println(g.ChainID)
	return nil
}
func loopback(address string) bool {
	host, _, e := net.SplitHostPort(strings.TrimPrefix(address, "tcp://"))
	ip := net.ParseIP(host)
	return e == nil && ip != nil && ip.IsLoopback()
}
func start(home, bin, inputs string) error {
	c := cfg.DefaultConfig()
	v := viper.New()
	v.SetConfigFile(filepath.Join(home, "config", "config.toml"))
	if e := v.ReadInConfig(); e != nil {
		return e
	}
	if e := v.Unmarshal(c); e != nil {
		return e
	}
	c.SetRoot(home)
	if e := c.ValidateBasic(); e != nil {
		return e
	}
	if !loopback(c.RPC.ListenAddress) || !loopback(c.P2P.ListenAddress) || c.RPC.Unsafe || c.P2P.PexReactor || c.PrivValidatorListenAddr != "" || c.RPC.GRPCListenAddress != "" || c.RPC.PprofListenAddress != "" || c.Instrumentation.Prometheus {
		return errors.New("N1 requires local fixed-peer validator configuration")
	}
	doc, _, e := trustedGenesis(c.GenesisFile())
	if e != nil {
		return e
	}
	var g bootstrap
	if e = json.Unmarshal(doc.AppState, &g); e != nil {
		return e
	}
	// A restored validator always retains its independent signer watermark.
	for _, p := range []string{c.PrivValidatorKeyFile(), c.PrivValidatorStateFile(), c.NodeKeyFile()} {
		if i, e := os.Lstat(p); e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("missing or unprotected validator material: %s", filepath.Base(p))
		}
	}
	key, e := p2p.LoadNodeKey(c.NodeKeyFile())
	if e != nil {
		return e
	}
	pv := privval.LoadFilePV(c.PrivValidatorKeyFile(), c.PrivValidatorStateFile())
	locked, e := fenced(pv, g.ChainID, filepath.Join(home, "config", "signer-watermark.json"))
	if e != nil {
		return e
	}
	w, e := launch(bin, filepath.Join(home, "data", "application"), inputs, g.Genesis)
	if e != nil {
		return e
	}
	defer w.close()
	info, e := w.call("info", nil)
	if e != nil {
		return e
	}
	if info.Chain != g.Chain || info.Genesis != g.Genesis || (info.Height == 0 && info.Root != g.AppHash) {
		return errors.New("application state does not match configured network")
	}
	app := &app{w: w, initial: g}
	logger := log.NewFilter(log.NewTMLogger(log.NewSyncWriter(os.Stderr)), log.AllowInfo())
	n, e := node.NewNode(c, locked, key, proxy.NewLocalClientCreator(app), node.DefaultGenesisDocProviderFunc(c), cfg.DefaultDBProvider, node.DefaultMetricsProvider(c.Instrumentation), logger)
	if e != nil {
		return e
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	if e = n.Start(); e != nil {
		return e
	}
	select {
	case <-stop:
		if e = n.Stop(); e != nil {
			return e
		}
		n.Wait()
	case <-n.Quit():
	}
	return nil
}
func trustedGenesis(path string) (*types.GenesisDoc, string, error) {
	raw, e := file(path, 64<<10)
	if e != nil {
		return nil, "", e
	}
	if e = strict(raw); e != nil {
		return nil, "", e
	}
	doc, e := types.GenesisDocFromJSON(raw)
	if e != nil {
		return nil, "", e
	}
	var g bootstrap
	if e = json.Unmarshal(doc.AppState, &g); e != nil || !initialized(g) || doc.ChainID != g.ChainID || doc.InitialHeight != 1 || strings.ToLower(hex.EncodeToString(doc.AppHash)) != g.AppHash || len(doc.Validators) != 4 {
		return nil, "", errors.New("invalid N1 genesis")
	}
	seen := map[string]bool{}
	for _, v := range doc.Validators {
		pk, ok := v.PubKey.(ed25519.PubKey)
		if !ok || len(pk) != 32 || v.Power != 1 || !bytes.Equal(pk.Address(), v.Address) || seen[string(v.Address)] {
			return nil, "", errors.New("invalid fixed validator roster")
		}
		seen[string(v.Address)] = true
	}
	digest := sha256.Sum256(raw)
	return doc, hex.EncodeToString(digest[:]), nil
}
func command(args []string) error {
	if len(args) == 5 || len(args) == 6 {
		if args[0] == "init" {
			base, e := strconv.Atoi(args[4])
			if e != nil {
				return e
			}
			if len(args) == 6 && args[5] != "relay" {
				return errors.New("unknown peer routing mode")
			}
			return initNet(args[1], args[2], args[3], base, len(args) == 6)
		}
	}
	if len(args) == 4 && args[0] == "start" {
		return start(args[1], args[2], args[3])
	}
	return clientCommand(args)
}
func main() {
	if e := command(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
}
