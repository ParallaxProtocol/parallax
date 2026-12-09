// Copyright 2025-2026 The Parallax Protocol Authors
// This file is part of the parallax library.
//
// The parallax library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The parallax library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the parallax library. If not, see <http://www.gnu.org/licenses/>.

package miner

import (
	"errors"
	"math"
	"math/big"
	"math/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ParallaxProtocol/parallax/v2/crypto"
	"github.com/ParallaxProtocol/parallax/v2/dbstore"
	"github.com/ParallaxProtocol/parallax/v2/kernel"
	"github.com/ParallaxProtocol/parallax/v2/kernel/chainparams"
	"github.com/ParallaxProtocol/parallax/v2/kernel/clique"
	"github.com/ParallaxProtocol/parallax/v2/kernel/xhash"
	"github.com/ParallaxProtocol/parallax/v2/primitives/rlp"
	"github.com/ParallaxProtocol/parallax/v2/primitives/types"
	"github.com/ParallaxProtocol/parallax/v2/script"
	"github.com/ParallaxProtocol/parallax/v2/support/event"
	"github.com/ParallaxProtocol/parallax/v2/util"
	"github.com/ParallaxProtocol/parallax/v2/validation"
	"github.com/ParallaxProtocol/parallax/v2/validation/rawdb"
	"github.com/ParallaxProtocol/parallax/v2/validation/state"
	"github.com/ParallaxProtocol/parallax/v2/validation/trie"
)

const (
	// testCode is the testing contract binary code which will initialises some
	// variables in constructor
	testCode = "0x60806040527fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0060005534801561003457600080fd5b5060fc806100436000396000f3fe6080604052348015600f57600080fd5b506004361060325760003560e01c80630c4dae8814603757806398a213cf146053575b600080fd5b603d607e565b6040518082815260200191505060405180910390f35b607c60048036036020811015606757600080fd5b81019080803590602001909291905050506084565b005b60005481565b806000819055507fe9e44f9f7da8c559de847a3232b57364adc0354f15a2cd8dc636d54396f9587a6000546040518082815260200191505060405180910390a15056fea265627a7a723058208ae31d9424f2d0bc2a3da1a5dd659db2d71ec322a17db8f87e19e209e3a1ff4a64736f6c634300050a0032"

	// testGas is the gas required for contract deployment.
	testGas = 144109
)

var (
	// Test chain configurations
	testTxPoolConfig  validation.TxPoolConfig
	xhashChainConfig  *chainparams.ChainConfig
	cliqueChainConfig *chainparams.ChainConfig

	// Test accounts
	testBankKey, _  = crypto.GenerateKey()
	testBankAddress = crypto.PubkeyToAddress(testBankKey.PublicKey)
	testBankFunds   = big.NewInt(1000000000000000000)

	testUserKey, _  = crypto.GenerateKey()
	testUserAddress = crypto.PubkeyToAddress(testUserKey.PublicKey)

	// Test transactions
	pendingTxs []*types.Transaction
	newTxs     []*types.Transaction

	testConfig = &Config{
		Recommit: time.Second,
		GasCeil:  chainparams.GenesisGasLimit,
	}
)

func init() {
	testTxPoolConfig = validation.DefaultTxPoolConfig
	testTxPoolConfig.Journal = ""
	xhashChainConfig = new(chainparams.ChainConfig)
	*xhashChainConfig = *chainparams.TestChainConfig
	cliqueChainConfig = new(chainparams.ChainConfig)
	*cliqueChainConfig = *chainparams.TestChainConfig
	cliqueChainConfig.Clique = &chainparams.CliqueConfig{
		Period: 10,
		Epoch:  30000,
	}

	signer := types.LatestSigner(chainparams.TestChainConfig)
	tx1 := types.MustSignNewTx(testBankKey, signer, &types.AccessListTx{
		ChainID:  chainparams.TestChainConfig.ChainID,
		Nonce:    0,
		To:       &testUserAddress,
		Value:    big.NewInt(1000),
		Gas:      chainparams.TxGas,
		GasPrice: big.NewInt(chainparams.InitialBaseFee),
	})
	pendingTxs = append(pendingTxs, tx1)

	tx2 := types.MustSignNewTx(testBankKey, signer, &types.LegacyTx{
		Nonce:    1,
		To:       &testUserAddress,
		Value:    big.NewInt(1000),
		Gas:      chainparams.TxGas,
		GasPrice: big.NewInt(chainparams.InitialBaseFee),
	})
	newTxs = append(newTxs, tx2)

	rand.Seed(time.Now().UnixNano())
}

// testWorkerBackend implements worker.Backend interfaces and wraps all information needed during the testing.
type testWorkerBackend struct {
	db      dbstore.Database
	txPool  *validation.TxPool
	chain   *validation.BlockChain
	genesis *validation.Genesis
}

func newTestWorkerBackend(t *testing.T, chainConfig *chainparams.ChainConfig, engine kernel.Engine, db dbstore.Database, n int) *testWorkerBackend {
	gspec := validation.Genesis{
		Config: chainConfig,
		Alloc:  validation.GenesisAlloc{testBankAddress: {Balance: testBankFunds}},
	}

	switch e := engine.(type) {
	case *clique.Clique:
		gspec.ExtraData = make([]byte, 32+util.AddressLength+crypto.SignatureLength)
		copy(gspec.ExtraData[32:32+util.AddressLength], testBankAddress.Bytes())
		e.Authorize(testBankAddress, func(addr util.Address, data []byte) ([]byte, error) {
			return crypto.Sign(crypto.Keccak256(data), testBankKey)
		})
	case *xhash.XHash:
	default:
		t.Fatalf("unexpected consensus engine type: %T", engine)
	}
	genesis := gspec.MustCommit(db)

	chain, _ := validation.NewBlockChain(db, &validation.CacheConfig{TrieDirtyDisabled: true}, gspec.Config, engine, script.Config{}, nil, nil)
	txpool := validation.NewTxPool(testTxPoolConfig, chainConfig, chain)

	// Generate a small n-block chain and an uncle block for it
	if n > 0 {
		blocks, _ := validation.GenerateChain(chainConfig, genesis, engine, db, n, func(i int, gen *validation.BlockGen) {
			gen.SetCoinbase(testBankAddress)
		})
		if _, err := chain.InsertChain(blocks); err != nil {
			t.Fatalf("failed to insert origin chain: %v", err)
		}
	}
	parent := genesis
	if n > 0 {
		parent = chain.GetBlockByHash(chain.CurrentBlock().ParentHash())
	}
	validation.GenerateChain(chainConfig, parent, engine, db, 1, func(i int, gen *validation.BlockGen) {
		gen.SetCoinbase(testUserAddress)
	})

	return &testWorkerBackend{
		db:      db,
		chain:   chain,
		txPool:  txpool,
		genesis: &gspec,
	}
}

func (b *testWorkerBackend) BlockChain() *validation.BlockChain { return b.chain }
func (b *testWorkerBackend) TxPool() *validation.TxPool         { return b.txPool }
func (b *testWorkerBackend) StateAtBlock(block *types.Block, reexec uint64, base *state.StateDB, checkLive bool, preferDisk bool) (statedb *state.StateDB, err error) {
	return nil, errors.New("not supported")
}

func (b *testWorkerBackend) newRandomUncle() *types.Block {
	var parent *types.Block
	cur := b.chain.CurrentBlock()
	if cur.NumberU64() == 0 {
		parent = b.chain.Genesis()
	} else {
		parent = b.chain.GetBlockByHash(b.chain.CurrentBlock().ParentHash())
	}
	blocks, _ := validation.GenerateChain(b.chain.Config(), parent, b.chain.Engine(), b.db, 1, func(i int, gen *validation.BlockGen) {
		addr := make([]byte, util.AddressLength)
		rand.Read(addr)
		gen.SetCoinbase(util.BytesToAddress(addr))
	})
	return blocks[0]
}

func (b *testWorkerBackend) newRandomTx(creation bool) *types.Transaction {
	var tx *types.Transaction
	gasPrice := big.NewInt(10 * chainparams.InitialBaseFee)
	if creation {
		tx, _ = types.SignTx(types.NewContractCreation(b.txPool.Nonce(testBankAddress), big.NewInt(0), testGas, gasPrice, util.FromHex(testCode)), types.HomesteadSigner{}, testBankKey)
	} else {
		tx, _ = types.SignTx(types.NewTransaction(b.txPool.Nonce(testBankAddress), testUserAddress, big.NewInt(1000), chainparams.TxGas, gasPrice, nil), types.HomesteadSigner{}, testBankKey)
	}
	return tx
}

func newTestWorker(t *testing.T, chainConfig *chainparams.ChainConfig, engine kernel.Engine, db dbstore.Database, blocks int) (*worker, *testWorkerBackend) {
	backend := newTestWorkerBackend(t, chainConfig, engine, db, blocks)
	backend.txPool.AddLocals(pendingTxs)
	w := newWorker(testConfig, chainConfig, engine, backend, new(event.TypeMux), nil, false)
	w.setCoinbase(testBankAddress)
	return w, backend
}

func TestGenerateBlockAndImportXHash(t *testing.T) {
	testGenerateBlockAndImport(t, false)
}

func TestGenerateBlockAndImportClique(t *testing.T) {
	testGenerateBlockAndImport(t, true)
}

func testGenerateBlockAndImport(t *testing.T, isClique bool) {
	var (
		engine      kernel.Engine
		chainConfig *chainparams.ChainConfig
		db          = rawdb.NewMemoryDatabase()
	)
	if isClique {
		chainConfig = chainparams.AllCliqueProtocolChanges
		chainConfig.Clique = &chainparams.CliqueConfig{Period: 1, Epoch: 30000}
		engine = clique.New(chainConfig.Clique, db)
	} else {
		chainConfig = chainparams.AllXHashProtocolChanges
		engine = xhash.NewFaker()
	}

	chainConfig.LondonBlock = big.NewInt(0)
	w, b := newTestWorker(t, chainConfig, engine, db, 0)
	defer w.close()

	// This test chain imports the mined blocks.
	db2 := rawdb.NewMemoryDatabase()
	b.genesis.MustCommit(db2)
	chain, _ := validation.NewBlockChain(db2, nil, b.chain.Config(), engine, script.Config{}, nil, nil)
	defer chain.Stop()

	// Ignore empty commit here for less noise.
	w.skipSealHook = func(task *task) bool {
		return len(task.receipts) == 0
	}

	// Wait for mined blocks.
	sub := w.mux.Subscribe(validation.NewMinedBlockEvent{})
	defer sub.Unsubscribe()

	// Start mining!
	w.start()

	for i := 0; i < 5; i++ {
		b.txPool.AddLocal(b.newRandomTx(true))
		b.txPool.AddLocal(b.newRandomTx(false))
		w.postSideBlock(validation.ChainSideEvent{Block: b.newRandomUncle()})
		w.postSideBlock(validation.ChainSideEvent{Block: b.newRandomUncle()})

		select {
		case ev := <-sub.Chan():
			block := ev.Data.(validation.NewMinedBlockEvent).Block
			if _, err := chain.InsertChain([]*types.Block{block}); err != nil {
				t.Fatalf("failed to insert new mined block %d: %v", block.NumberU64(), err)
			}
		case <-time.After(10 * time.Second): // Worker needs 5s to include new changes.
			t.Fatalf("timeout")
		}
	}
}

func TestEmptyWorkXHash(t *testing.T) {
	testEmptyWork(t, xhashChainConfig, xhash.NewFaker())
}

func TestEmptyWorkClique(t *testing.T) {
	testEmptyWork(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()))
}

func testEmptyWork(t *testing.T, chainConfig *chainparams.ChainConfig, engine kernel.Engine) {
	defer engine.Close()

	w, _ := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	var (
		taskIndex int
		taskCh    = make(chan struct{}, 2)
	)
	checkEqual := func(t *testing.T, task *task, index int) {
		// The first empty work without any txs included
		receiptLen, balance := 0, big.NewInt(0)
		if index == 1 {
			// The second full work with 1 tx included
			receiptLen, balance = 1, big.NewInt(1000)
		}
		if len(task.receipts) != receiptLen {
			t.Fatalf("receipt number mismatch: have %d, want %d", len(task.receipts), receiptLen)
		}
		if task.state.GetBalance(testUserAddress).Cmp(balance) != 0 {
			t.Fatalf("account balance mismatch: have %d, want %d", task.state.GetBalance(testUserAddress), balance)
		}
	}
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 1 {
			checkEqual(t, task, taskIndex)
			taskIndex += 1
			taskCh <- struct{}{}
		}
	}
	w.skipSealHook = func(task *task) bool { return true }
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	w.start() // Start mining!
	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(3 * time.Second).C:
			t.Error("new task timeout")
		}
	}
}

func TestRegenerateMiningBlockXHash(t *testing.T) {
	testRegenerateMiningBlock(t, xhashChainConfig, xhash.NewFaker())
}

func TestRegenerateMiningBlockClique(t *testing.T) {
	testRegenerateMiningBlock(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()))
}

func testRegenerateMiningBlock(t *testing.T, chainConfig *chainparams.ChainConfig, engine kernel.Engine) {
	defer engine.Close()

	w, b := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	taskCh := make(chan struct{}, 3)

	taskIndex := 0
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 1 {
			// The first task is an empty task, the second
			// one has 1 pending tx, the third one has 2 txs
			if taskIndex == 2 {
				receiptLen, balance := 2, big.NewInt(2000)
				if len(task.receipts) != receiptLen {
					t.Errorf("receipt number mismatch: have %d, want %d", len(task.receipts), receiptLen)
				}
				if task.state.GetBalance(testUserAddress).Cmp(balance) != 0 {
					t.Errorf("account balance mismatch: have %d, want %d", task.state.GetBalance(testUserAddress), balance)
				}
			}
			taskCh <- struct{}{}
			taskIndex += 1
		}
	}
	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}

	w.start()
	// Ignore the first two works
	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(10 * time.Second).C:
			t.Error("new task timeout")
		}
	}
	b.txPool.AddLocals(newTxs)
	time.Sleep(time.Second)

	select {
	case <-taskCh:
	case <-time.NewTimer(10 * time.Second).C:
		t.Error("new task timeout")
	}
}

func TestAdjustIntervalXHash(t *testing.T) {
	testAdjustInterval(t, xhashChainConfig, xhash.NewFaker())
}

func TestAdjustIntervalClique(t *testing.T) {
	testAdjustInterval(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()))
}

func testAdjustInterval(t *testing.T, chainConfig *chainparams.ChainConfig, engine kernel.Engine) {
	defer engine.Close()

	w, _ := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	var (
		progress = make(chan struct{}, 10)
		result   = make([]float64, 0, 10)
		index    = 0
		start    uint32
	)
	w.resubmitHook = func(minInterval time.Duration, recommitInterval time.Duration) {
		// Short circuit if interval checking hasn't started.
		if atomic.LoadUint32(&start) == 0 {
			return
		}
		var wantMinInterval, wantRecommitInterval time.Duration

		switch index {
		case 0:
			// setRecommitInterval(3s) → clamped to new min (5s)
			wantMinInterval, wantRecommitInterval = 5*time.Second, 5*time.Second
		case 1:
			// inc=true, ratio=0.8, starting from prev=5s
			// recalc: next = prev*(1-a) + a*(prev/ratio + bias)
			// where a=intervalAdjustRatio (0.1), bias=intervalAdjustBias (200ms)
			prev := float64((5 * time.Second).Nanoseconds())
			estimate := prev*(1-intervalAdjustRatio) +
				intervalAdjustRatio*(prev/0.8+intervalAdjustBias)
			wantMinInterval, wantRecommitInterval = 5*time.Second, time.Duration(estimate)*time.Nanosecond
		case 2:
			// dec=false → drift back toward min with negative bias
			prev := result[index-1] // nanoseconds from previous hook call
			min := float64((5 * time.Second).Nanoseconds())
			estimate := prev*(1-intervalAdjustRatio) +
				intervalAdjustRatio*(min-intervalAdjustBias)
			wantMinInterval, wantRecommitInterval = 5*time.Second, time.Duration(estimate)*time.Nanosecond
		case 3:
			// setRecommitInterval(500ms) → clamped to new min (5s)
			wantMinInterval, wantRecommitInterval = 5*time.Second, 5*time.Second
		}

		// Check interval
		if minInterval != wantMinInterval {
			t.Errorf("resubmit min interval mismatch: have %v, want %v ", minInterval, wantMinInterval)
		}
		if recommitInterval != wantRecommitInterval {
			t.Errorf("resubmit interval mismatch: have %v, want %v", recommitInterval, wantRecommitInterval)
		}
		result = append(result, float64(recommitInterval.Nanoseconds()))
		index += 1
		progress <- struct{}{}
	}
	w.start()

	time.Sleep(time.Second) // Ensure two tasks have been summitted due to start opt
	atomic.StoreUint32(&start, 1)

	w.setRecommitInterval(3 * time.Second)
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.resubmitAdjustCh <- &intervalAdjust{inc: true, ratio: 0.8}
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.resubmitAdjustCh <- &intervalAdjust{inc: false}
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.setRecommitInterval(500 * time.Millisecond)
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}
}

func TestGetSealingWorkXHash(t *testing.T) {
	testGetSealingWork(t, xhashChainConfig, xhash.NewFaker(), false)
}

func TestGetSealingWorkClique(t *testing.T) {
	testGetSealingWork(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()), false)
}

func TestGetSealingWorkPostMerge(t *testing.T) {
	local := new(chainparams.ChainConfig)
	*local = *xhashChainConfig
	testGetSealingWork(t, local, xhash.NewFaker(), true)
}

func testGetSealingWork(t *testing.T, chainConfig *chainparams.ChainConfig, engine kernel.Engine, postMerge bool) {
	defer engine.Close()

	w, b := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	w.setExtra([]byte{0x01, 0x02})

	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	timestamp := uint64(time.Now().Unix())
	assertBlock := func(block *types.Block, number uint64, coinbase util.Address) {
		if block.Time() != timestamp {
			// Sometime the timestamp will be mutated if the timestamp
			// is even smaller than parent block's. It's OK.
			t.Logf("Invalid timestamp, want %d, get %d", timestamp, block.Time())
		}
		_, isClique := engine.(*clique.Clique)
		if !isClique {
			if len(block.Extra()) != 0 {
				t.Error("Unexpected extra field")
			}
			if block.Coinbase() != coinbase {
				t.Errorf("Unexpected coinbase got %x want %x", block.Coinbase(), coinbase)
			}
		} else {
			if block.Coinbase() != (util.Address{}) {
				t.Error("Unexpected coinbase")
			}
		}
		if block.Nonce() != 0 {
			t.Error("Unexpected block nonce")
		}
		if block.NumberU64() != number {
			t.Errorf("Mismatched block number, want %d got %d", number, block.NumberU64())
		}
	}
	cases := []struct {
		parent       util.Hash
		coinbase     util.Address
		expectNumber uint64
		expectErr    bool
	}{
		{
			b.chain.Genesis().Hash(),
			util.HexToAddress("0xdeadbeef"),
			uint64(1),
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			util.HexToAddress("0xdeadbeef"),
			b.chain.CurrentBlock().NumberU64() + 1,
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			util.Address{},
			b.chain.CurrentBlock().NumberU64() + 1,
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			util.Address{},
			b.chain.CurrentBlock().NumberU64() + 1,
			false,
		},
		{
			util.HexToHash("0xdeadbeef"),
			util.HexToAddress("0xdeadbeef"),
			0,
			true,
		},
	}

	// This API should work even when the automatic sealing is not enabled
	for _, c := range cases {
		resChan, errChan, _ := w.getSealingBlock(c.parent, timestamp, c.coinbase, false)
		block := <-resChan
		err := <-errChan
		if c.expectErr {
			if err == nil {
				t.Error("Expect error but get nil")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error %v", err)
			}
			assertBlock(block, c.expectNumber, c.coinbase)
		}
	}

	// This API should work even when the automatic sealing is enabled
	w.start()
	for _, c := range cases {
		resChan, errChan, _ := w.getSealingBlock(c.parent, timestamp, c.coinbase, false)
		block := <-resChan
		err := <-errChan
		if c.expectErr {
			if err == nil {
				t.Error("Expect error but get nil")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error %v", err)
			}
			assertBlock(block, c.expectNumber, c.coinbase)
		}
	}
}

// TestBlockSizeLimit checks that the miner stops packing transactions before
// the block grows past maxBlockSize, even when the gas limit would allow many
// more: a larger block is valid but no peer accepts a message that big.
func TestBlockSizeLimit(t *testing.T) {
	engine := xhash.NewFaker()
	defer engine.Close()

	w, _ := newTestWorker(t, xhashChainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	env, err := w.prepareWork(&generateParams{timestamp: uint64(time.Now().Unix()), noTxs: true})
	if err != nil {
		t.Fatalf("failed to prepare work: %v", err)
	}
	defer env.discard()

	// 100 transactions of 120 KB of non-zero calldata each come to about
	// 12 MB and 194M gas: well within the 600M gas limit, well past the
	// size cap.
	const count = 100
	data := make([]byte, 120*1024)
	for i := range data {
		data[i] = 0xff
	}
	signer := types.LatestSigner(xhashChainConfig)
	gas := chainparams.TxGas + uint64(len(data))*chainparams.TxDataNonZeroGasEIP2028
	gasPrice := big.NewInt(2 * chainparams.InitialBaseFee)
	if env.header.GasLimit < count*gas {
		t.Fatalf("test needs a gas limit of at least %d, have %d", count*gas, env.header.GasLimit)
	}
	pending := make(types.Transactions, 0, count)
	for i := 0; i < count; i++ {
		pending = append(pending, types.MustSignNewTx(testBankKey, signer, &types.LegacyTx{
			Nonce:    uint64(i),
			To:       &testUserAddress,
			Gas:      gas,
			GasPrice: gasPrice,
			Data:     data,
		}))
	}
	txs := types.NewTransactionsByPriceAndNonce(env.signer, map[util.Address]types.Transactions{testBankAddress: pending}, env.header.BaseFee)
	if err := w.commitTransactions(env, txs, nil); err != nil {
		t.Fatalf("failed to commit transactions: %v", err)
	}
	if len(env.txs) == 0 || len(env.txs) == count {
		t.Fatalf("included %d of %d transactions, want the size cap to stop part way", len(env.txs), count)
	}
	block := types.NewBlock(env.header, env.txs, nil, env.receipts, trie.NewStackTrie(nil))
	enc, err := rlp.EncodeToBytes(block)
	if err != nil {
		t.Fatalf("failed to encode block: %v", err)
	}
	if len(enc) > maxBlockSize {
		t.Fatalf("block is %d bytes, over the %d byte cap", len(enc), maxBlockSize)
	}
	// The cap should be filled, not left mostly empty: one more transaction
	// must not have fit.
	if room := maxBlockSize - len(enc); room > len(pending[0].Data())+blockSizeReserve {
		t.Fatalf("block is %d bytes with %d left, another transaction would have fit", len(enc), room)
	}
}

// TestBlockSizeReserve checks that blockSizeReserve covers everything in a
// block but its transactions, with every header field at its largest.
func TestBlockSizeReserve(t *testing.T) {
	max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	header := &types.Header{
		Difficulty:     max,
		Number:         max,
		GasLimit:       math.MaxUint64,
		GasUsed:        math.MaxUint64,
		Time:           math.MaxUint64,
		EpochStartTime: math.MaxUint64,
		Extra:          make([]byte, chainparams.MaximumExtraDataSize),
		BaseFee:        max,
	}
	for i := range header.Bloom {
		header.Bloom[i] = 0xff
	}
	empty, err := rlp.EncodeToBytes(types.NewBlockWithHeader(header))
	if err != nil {
		t.Fatal(err)
	}
	// An RLP list prefix is at most 5 bytes for any length below 4 GiB, and
	// the empty block already counts one byte of each list's prefix.
	if need := len(empty) + 2*4; need > blockSizeReserve {
		t.Fatalf("a block with no transactions needs %d bytes besides them, reserve is %d", need, blockSizeReserve)
	}
}
