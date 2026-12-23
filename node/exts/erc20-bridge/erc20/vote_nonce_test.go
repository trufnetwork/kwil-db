//go:build kwiltest

package erc20

import (
	"context"
	"math/big"
	"testing"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	kwilcrypto "github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/exts/evm-sync/chains"
	orderedsync "github.com/trufnetwork/kwil-db/node/exts/ordered-sync"
)

// TestEpochVotesHaveNonceZero checks that a vote needs nonce 0, and that the
// epoch listings return the votes with that nonce.
func TestEpochVotesHaveNonceZero(t *testing.T) {
	ctx := context.Background()
	db, err := newTestDB()
	require.NoError(t, err)
	defer db.Close()

	tx, err := db.BeginTx(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)

	defer orderedsync.ForTestingReset()
	defer ForTestingResetSingleton()
	app := setup(t, tx)

	id := newUUID()
	chainInfo, ok := chains.GetChainInfoByID("1")
	require.True(t, ok)
	require.NoError(t, createNewRewardInstance(ctx, app, &userProvidedData{
		ID:                 id,
		ChainInfo:          &chainInfo,
		EscrowAddress:      ethcommon.HexToAddress("0x00000000000000000000000000000000000000dd"),
		DistributionPeriod: 3600,
	}))
	epoch := &PendingEpoch{ID: newUUID(), StartHeight: 10, StartTime: 10}
	require.NoError(t, createEpoch(ctx, app, epoch, id))
	total, err := erc20ValueFromBigInt(big.NewInt(1))
	require.NoError(t, err)
	blockHash, root := make([]byte, 32), []byte("vote-nonce-test-root-32-bytes-ok")
	require.NoError(t, finalizeEpoch(ctx, app, epoch.ID, 20, blockHash, root, total))

	call := func(caller, method string, resultFn func([]any) error, args ...any) error {
		ectx := &common.EngineContext{TxContext: &common.TxContext{Ctx: ctx, Caller: caller, BlockContext: &common.BlockContext{Height: 30}}}
		return maaMetaMethod(t, method).Handler(ectx, app, append([]any{id}, args...), resultFn)
	}
	vote := func(caller string, nonce int64, sig []byte) error {
		return call(caller, "vote_epoch", maaNoResult, epoch.ID, nonce, sig)
	}

	const caller = "0x0000000000000000000000000000000000000002"
	for _, nonce := range []int64{0, 7} {
		require.NoError(t, voteEpoch(ctx, app, epoch.ID, ethcommon.HexToAddress("0x01"), nonce, make([]byte, 65)))
	}
	for method, args := range map[string][]any{"get_active_epochs": nil, "list_epochs": {int64(0), int64(10)}} {
		var nonces []int64
		require.NoError(t, call(caller, method, func(row []any) error {
			require.Equal(t, epoch.ID, row[0].(*types.UUID))
			nonces = append(nonces, row[9].([]int64)...)
			return nil
		}, args...), method)
		require.Equal(t, []int64{0}, nonces, method)
	}

	// a vote with nonce 0 confirms the epoch
	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	app.Validators = &mockValidators{validators: []*types.Validator{{
		AccountID: types.AccountID{Identifier: crypto.CompressPubkey(&key.PublicKey), KeyType: kwilcrypto.KeyTypeSecp256k1},
		Power:     1,
	}}}
	hash, err := computeEpochMessageHash(root, blockHash)
	require.NoError(t, err)
	sig, err := signMessage(hash, key)
	require.NoError(t, err)
	voter := crypto.PubkeyToAddress(key.PublicKey).Hex()
	require.ErrorContains(t, vote(voter, 7, sig), "nonce must be 0")
	require.NoError(t, vote(voter, 0, sig))
	open, err := canVoteEpoch(ctx, app, epoch.ID)
	require.NoError(t, err)
	require.False(t, open, "the epoch must be confirmed")
}
