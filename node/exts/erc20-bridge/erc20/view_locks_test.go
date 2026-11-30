package erc20

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"testing"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/exts/erc20-bridge/utils"
	"github.com/trufnetwork/kwil-db/node/exts/evm-sync/chains"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

// viewTestInstance returns an active, synced reward instance.
func viewTestInstance(escrow string, decimals int64) *rewardExtensionInfo {
	id := uuidForChainAndEscrow("sepolia", escrow)
	epochID := types.NewUUIDV5([]byte("view-test-epoch-" + escrow))
	return &rewardExtensionInfo{
		userProvidedData: userProvidedData{
			ID:                 &id,
			ChainInfo:          &chains.ChainInfo{Name: "sepolia", ID: "11155111"},
			EscrowAddress:      ethcommon.HexToAddress(escrow),
			DistributionPeriod: 3600,
		},
		syncedRewardData: syncedRewardData{
			Erc20Address:  ethcommon.HexToAddress("0x00000000000000000000000000000000000000ee"),
			Erc20Decimals: decimals,
		},
		synced:       true,
		syncedAt:     42,
		active:       true,
		ownedBalance: types.MustParseDecimalExplicit("1000", 78, 0),
		currentEpoch: &PendingEpoch{ID: epochID, StartHeight: 1, StartTime: 1},
	}
}

// withInstances makes the singleton hold only infos for the test, and
// restores the instances it held after.
func withInstances(t *testing.T, infos ...*rewardExtensionInfo) {
	t.Helper()
	saved := map[types.UUID]*rewardExtensionInfo{}
	getSingleton().instances.Exclusive(func(m map[types.UUID]*rewardExtensionInfo) {
		maps.Copy(saved, m)
		clear(m)
		for _, info := range infos {
			m[*info.ID] = info
		}
	})
	t.Cleanup(func() {
		getSingleton().instances.Exclusive(func(m map[types.UUID]*rewardExtensionInfo) {
			clear(m)
			maps.Copy(m, saved)
		})
	})
}

// canLockInstance reports an error if the instance's lock cannot be taken
// for writing, which block code needs to change the instance.
func canLockInstance(info *rewardExtensionInfo) error {
	if !info.mu.TryLock() {
		return errors.New("the instance lock is held while resultFn runs")
	}
	info.mu.Unlock()
	return nil
}

func viewTestCtx() (*common.EngineContext, *common.App) {
	ctx := &common.EngineContext{TxContext: &common.TxContext{
		Ctx:          context.Background(),
		Caller:       "0x5555555555555555555555555555555555555555",
		BlockContext: &common.BlockContext{Height: 1},
	}}
	return ctx, &common.App{Engine: noBalanceEngine{}}
}

// TestViewMethodsReleaseInstanceLock checks that the view methods that read
// an instance call resultFn without holding the instance's lock, so a
// caller's code cannot make block code wait, and that they return the
// instance's values.
func TestViewMethodsReleaseInstanceLock(t *testing.T) {
	info := viewTestInstance("0x00000000000000000000000000000000000000c1", 18)
	withInstances(t, info)
	ctx, app := viewTestCtx()

	call := func(t *testing.T, method string, inputs ...any) []any {
		t.Helper()
		var got []any
		err := registeredMetaMethod(t, method).Handler(ctx, app, inputs, func(row []any) error {
			if err := canLockInstance(info); err != nil {
				return err
			}
			got = row
			return nil
		})
		require.NoError(t, err)
		return got
	}

	t.Run("info", func(t *testing.T) {
		got := call(t, "info", info.ID)

		erc20 := info.Erc20Address.Hex()
		decimals := int64(18)
		syncedAt := int64(42)
		require.Equal(t, []any{
			"sepolia",
			info.EscrowAddress.Hex(),
			"1h0m0s",
			&erc20,
			&decimals,
			info.ownedBalance,
			true,
			&syncedAt,
			true,
		}, got)

		// the values are copies, not pointers into the instance
		require.NotSame(t, &info.syncedRewardData.Erc20Decimals, got[4])
		require.NotSame(t, info.ownedBalance, got[5])
		require.NotSame(t, &info.syncedAt, got[7])
	})

	t.Run("decimals", func(t *testing.T) {
		require.Equal(t, []any{int64(18)}, call(t, "decimals", info.ID))
	})

	t.Run("scale_down", func(t *testing.T) {
		amount := types.MustParseDecimalExplicit("1500000000000000000", 78, 0)
		want, err := scaleDownUint256(amount, 18)
		require.NoError(t, err)
		got := call(t, "scale_down", info.ID, amount)
		require.Equal(t, []any{want.String()}, got)
		require.Equal(t, "1.500000000000000000", got[0])
	})

	t.Run("scale_up", func(t *testing.T) {
		parsed, err := types.ParseDecimalExplicit("1.5", 78, 18)
		require.NoError(t, err)
		want, err := scaleUpUint256(parsed, 18)
		require.NoError(t, err)
		got := call(t, "scale_up", info.ID, "1.5")
		require.Equal(t, []any{want}, got)
		require.Equal(t, "1500000000000000000", got[0].(*types.Decimal).String())
	})
}

// TestListReleasesInstancesLock checks that list calls resultFn without
// holding the instance map's lock, so block code can add an instance while a
// caller's code runs, and that it returns every instance in ID order.
func TestListReleasesInstancesLock(t *testing.T) {
	a := viewTestInstance("0x00000000000000000000000000000000000000a1", 18)
	b := viewTestInstance("0x00000000000000000000000000000000000000b2", 6)
	withInstances(t, a, b)
	ctx, app := viewTestCtx()

	extra := viewTestInstance("0x00000000000000000000000000000000000000c3", 6)
	var rows [][]any
	err := registeredMetaMethod(t, "list").Handler(ctx, app, nil, func(row []any) error {
		if len(rows) == 0 {
			done := make(chan struct{})
			go func() {
				getSingleton().instances.Set(*extra.ID, extra)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				return errors.New("adding an instance waited for resultFn")
			}
		}
		rows = append(rows, row)
		return nil
	})
	require.NoError(t, err)

	first, second := a, b
	if b.ID.String() < a.ID.String() {
		first, second = b, a
	}
	require.Equal(t, [][]any{
		{first.ID, "sepolia", first.EscrowAddress.Hex()},
		{second.ID, "sepolia", second.EscrowAddress.Hex()},
	}, rows)

	_, ok := getSingleton().instances.Get(*extra.ID)
	require.True(t, ok)
}

// walletRewardsEngine answers the statements of list_wallet_rewards: the
// wallet's epochs with one epoch row, and the epoch's signatures with no rows.
// It fails a statement if the instance lock is held while it runs.
type walletRewardsEngine struct {
	noBalanceEngine
	info  *rewardExtensionInfo
	epoch []any
}

func (e *walletRewardsEngine) ExecuteWithoutEngineCtx(_ context.Context, _ sql.DB, stmt string, _ map[string]any, fn func(*common.Row) error) error {
	if !e.info.mu.TryLock() {
		return errors.New("the instance lock is held while a statement runs")
	}
	e.info.mu.Unlock()

	switch {
	case strings.Contains(stmt, "FROM epoch_rewards"):
		return fn(&common.Row{Values: e.epoch})
	case strings.Contains(stmt, "FROM epoch_votes"):
		return nil
	}
	return fmt.Errorf("unexpected statement: %s", stmt)
}

// TestListWalletRewardsReleasesInstanceLock checks that list_wallet_rewards
// holds the instance lock neither while its statements run nor while
// resultFn runs, and returns the epoch's reward.
func TestListWalletRewardsReleasesInstanceLock(t *testing.T) {
	info := viewTestInstance("0x00000000000000000000000000000000000000e5", 18)
	withInstances(t, info)

	wallet := ethcommon.HexToAddress("0x7777777777777777777777777777777777777777")
	blockHash := [32]byte{1, 2, 3}
	amount := big.NewInt(100)
	tree, root, err := utils.GenRewardMerkleTree([]string{wallet.Hex()}, []*big.Int{amount}, info.EscrowAddress.Hex(), blockHash)
	require.NoError(t, err)
	// the tree is cached by its root, so the handler does not build it from
	// the epoch's rewards
	var root32 [32]byte
	copy(root32[:], root)
	mtLRUCache.Put(root32, tree)

	epochID := types.NewUUIDV5([]byte("view-test-wallet-rewards-epoch"))
	engine := &walletRewardsEngine{info: info, epoch: []any{
		epochID, int64(10), int64(1000), root, types.MustParseDecimalExplicit("100", 78, 0),
		int64(20), blockHash[:], true, nil,
	}}
	ctx, _ := viewTestCtx()
	app := &common.App{Engine: engine}

	var rows [][]any
	err = registeredMetaMethod(t, "list_wallet_rewards").Handler(ctx, app, []any{info.ID, wallet.Hex(), false}, func(row []any) error {
		if err := canLockInstance(info); err != nil {
			return err
		}
		rows = append(rows, row)
		return nil
	})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "sepolia", rows[0][0])
	require.Equal(t, "11155111", rows[0][1])
	require.Equal(t, info.EscrowAddress.String(), rows[0][2])
	require.Equal(t, wallet.String(), rows[0][4])
	require.Equal(t, "100", rows[0][5].(*types.Decimal).String())
}
