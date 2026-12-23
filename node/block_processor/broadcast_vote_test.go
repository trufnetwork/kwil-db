package blockprocessor

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/config"
	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
)

// TestBroadcastVoteIDTxRefused checks that a validator whose own vote is refused
// by its mempool still executes the block, and sends the vote with a later block.
func TestBroadcastVoteIDTxRefused(t *testing.T) {
	leaderPriv, _ := genNodeKeyAndSigner(t)
	valPriv, valSigner := genNodeKeyAndSigner(t)
	genCfg := config.DefaultGenesisConfig()
	genCfg.Leader = types.PublicKey{PublicKey: leaderPriv.Public()}

	refuse := errors.New("refused")
	sent := 0
	bp := &BlockProcessor{
		db:            &mockDB{},
		log:           log.DiscardLogger,
		signer:        valSigner,
		chainCtx:      &common.ChainContext{ChainID: "test", NetworkParameters: genCfg.NetworkParameters.Clone()},
		txapp:         &mockTxApp{},
		genesisParams: genCfg,
		events:        newMockEventStore([]*types.VotableEvent{evt1}),
		validators: newValidatorStore([]*types.Validator{{
			AccountID: types.AccountID{Identifier: valPriv.Public().Bytes(), KeyType: crypto.KeyTypeSecp256k1},
			Power:     1,
		}}),
		broadcastTxFn: func(context.Context, *types.Transaction, uint8) (types.Hash, *types.TxResult, error) {
			if refuse == nil {
				sent++
			}
			return types.Hash{}, nil, refuse
		},
	}

	ctx := context.Background()
	require.NoError(t, bp.BroadcastVoteIDTx(ctx, &mockTx{}), "a refused vote must not fail the block")

	refuse = nil
	require.NoError(t, bp.BroadcastVoteIDTx(ctx, &mockTx{}))
	require.Equal(t, 1, sent, "the vote is sent once the mempool takes it")
	require.NoError(t, bp.BroadcastVoteIDTx(ctx, &mockTx{}))
	require.Equal(t, 1, sent, "a vote that was sent is not sent again")
}
