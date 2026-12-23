//go:build pglive

package consensus

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/config"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	ktypes "github.com/trufnetwork/kwil-db/core/types"
	blockprocessor "github.com/trufnetwork/kwil-db/node/block_processor"
	"github.com/trufnetwork/kwil-db/node/types"
)

var errWrongSignature = errors.New("wrong signature")

// signaturesEngine is a committingEngine whose block processor refuses the
// signatures of the blocks in refused, and counts the blocks it verifies. It
// comes with block 2, its commit info, and another block 2 to refuse.
func signaturesEngine(t *testing.T, fetch BlkRequester) (ce *ConsensusEngine, bp *testBlockProcessor, verified *int, good, bad *blockAnnounce) {
	t.Helper()
	var badID ktypes.Hash
	verified = new(int)
	bp = &testBlockProcessor{verify: func(blk *ktypes.Block) error {
		*verified++
		if blk.Hash() == badID {
			return errWrongSignature
		}
		return nil
	}}
	ce = committingEngine(t, bp, fetch)
	key := newKey(t)
	blk, ci := followingBlock(t, ce, key, ktypes.Hash{})

	hdr := blk.Header
	badBlk := ktypes.NewBlock(2, hdr.PrevHash, hdr.PrevAppHash, hdr.ValidatorSetHash, hdr.NetworkParamsHash,
		hdr.Timestamp.Add(-time.Second), nil)
	badID = badBlk.Hash()
	return ce, bp, verified, &blockAnnounce{blk: blk, blkID: blk.Hash(), ci: ci},
		&blockAnnounce{blk: badBlk, blkID: badID, ci: signedBy(t, badID, ktypes.Hash{}, key)}
}

// A block with a wrong signature is not executed when it is announced, and
// gives its height back, as a block that does not follow does.
func TestCommitBlockRefusesAWrongSignature(t *testing.T) {
	ce, bp, verified, good, bad := signaturesEngine(t, nil)
	ctx := context.Background()

	require.ErrorIs(t, ce.commitBlock(ctx, bad.blk, bad.ci, bad.blkID, func() {}), errWrongSignature)
	require.Zero(t, bp.executions.Load())
	require.EqualValues(t, 1, ce.lastCommitHeight())
	require.Equal(t, 1, *verified)

	// Without the validators' votes, a block is refused before its signatures
	// are verified.
	unsigned := signedBy(t, good.blkID, ktypes.Hash{}, newKey(t))
	require.ErrorContains(t, ce.commitBlock(ctx, good.blk, unsigned, good.blkID, func() {}), "error validating commitInfo")
	require.Equal(t, 1, *verified)

	require.NoError(t, ce.commitBlock(ctx, good.blk, good.ci, good.blkID, func() {}))
	require.EqualValues(t, 2, ce.lastCommitHeight())
	require.EqualValues(t, 1, bp.executions.Load())
	require.Equal(t, 2, *verified)
}

// A block that the validators committed with a wrong signature is the same
// block from every peer. It stops catch-up, as a block that does not follow
// does, and no peer is held back for it.
func TestReplayBlockFromNetwork_AWrongSignatureStaysFatal(t *testing.T) {
	var bad *blockAnnounce
	var rejected int
	ce, bp, verified, _, bad := signaturesEngine(t, func(context.Context, int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		return bad.blkID, ktypes.EncodeBlock(bad.blk), bad.ci, 2, func() { rejected++ }, nil
	})

	err := replayWithin(t, ce, 10*time.Second)
	require.ErrorIs(t, err, errWrongSignature)
	require.ErrorContains(t, err, "failed to apply block at height: 2")
	require.NotErrorIs(t, err, errUncommittedBlock)
	require.Zero(t, rejected)
	require.Equal(t, 1, *verified)
	require.Zero(t, bp.executions.Load())
	require.EqualValues(t, 1, ce.lastCommitHeight())
}

// A validator answers a proposed block with a wrong signature, or with a
// transaction that is not complete, as it does any other invalid block: with a
// NACK, and without executing it. It verifies a good block once, when it is
// proposed, and not again when it is committed.
func TestProcessBlockProposalRefusesAWrongSignature(t *testing.T) {
	ce, bp, verified, good, bad := signaturesEngine(t, nil)
	ce.role.Store(types.RoleValidator)
	acks := make(chan *types.AckRes, 1)
	ce.ackBroadcaster = func(msg *types.AckRes) error {
		acks <- msg
		return nil
	}
	ctx := context.Background()
	propose := func(blk *ktypes.Block) (*types.AckRes, error) {
		err := ce.processBlockProposal(ctx, &blockProposal{height: blk.Header.Height, blkHash: blk.Hash(), blk: blk, done: func() {}})
		return <-acks, err
	}
	refused := func(blk *ktypes.Block, reason string) {
		t.Helper()
		ack, err := propose(blk)
		require.ErrorContains(t, err, reason)
		require.False(t, ack.ACK)
		require.Equal(t, types.NackStatusInvalidBlock, *ack.NackStatus)
		require.Equal(t, blk.Hash(), ack.BlkHash)
		require.Zero(t, bp.executions.Load())
		require.Nil(t, ce.state.blkProp)
	}

	refused(bad.blk, "error validating block: wrong signature")

	otherRoot := *good.blk.Header
	otherRoot.MerkleRoot = ktypes.Hash{1}
	refused(&ktypes.Block{Header: &otherRoot}, "error validating block: merkleroot mismatch")

	hdr := good.blk.Header
	bp.params.MaxBlockSize = 1000
	for _, tx := range []*ktypes.Transaction{{}, {Body: &ktypes.TransactionBody{}}, {Signature: &auth.Signature{}}} {
		incomplete := ktypes.NewBlock(2, hdr.PrevHash, hdr.PrevAppHash, hdr.ValidatorSetHash, bp.params.Hash(), hdr.Timestamp, []*ktypes.Transaction{tx})
		refused(incomplete, "error validating block: transaction 0 has no body or no signature")
	}
	bp.params.MaxBlockSize = 0
	require.Equal(t, 1, *verified)

	ack, err := propose(good.blk)
	require.NoError(t, err)
	require.True(t, ack.ACK)
	require.Equal(t, 2, *verified)
	require.NoError(t, ce.commitBlock(ctx, good.blk, good.ci, good.blkID, func() {}))
	require.EqualValues(t, 2, ce.lastCommitHeight())
	require.EqualValues(t, 1, bp.executions.Load())
	require.Equal(t, 2, *verified, "a block verified when proposed is not verified again")
}

// A validator with a real block processor verifies the signatures of a proposed
// block from the height on.
func TestBlockSignaturesHeight(t *testing.T) {
	for _, tc := range []struct {
		name     string
		height   int64 // the first block whose signatures are verified
		verified bool  // whether those of block 1 are
	}{
		{"off by default", 0, false},
		{"below the height", 2, false},
		{"at the height", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.height != 0 {
				blockprocessor.SetBlockSignaturesHeight(func(chainID string) int64 {
					if chainID == config.DefaultGenesisConfig().ChainID {
						return tc.height
					}
					return math.MaxInt64
				})
				t.Cleanup(func() { blockprocessor.SetBlockSignaturesHeight(nil) })
			}

			ceConfigs, valSet := generateTestCEConfig(t, 2, false)
			leader, err := New(ceConfigs[0])
			require.NoError(t, err)
			val, err := New(ceConfigs[1])
			require.NoError(t, err)

			acks := make(chan *types.AckRes, 10)
			fns := broadcastFns
			fns.AckBroadcaster = func(msg *types.AckRes) error {
				acks <- msg
				return nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				val.Start(ctx, fns, peerFns)
			}()
			t.Cleanup(func() {
				cancel()
				wg.Wait()
			})
			require.Eventually(t, func() bool { return !val.InCatchup() }, 10*time.Second, 50*time.Millisecond)

			// propose sends block 1 with tx, as the validator decodes it from the
			// leader, and returns its answer. A later block takes the place of the
			// one before it.
			hdr := createBlockProposals(t, leader, valSet)[0].blk.Header
			stamp := hdr.Timestamp
			propose := func(tx *ktypes.Transaction) *types.AckRes {
				stamp = stamp.Add(time.Second)
				sent := ktypes.NewBlock(1, hdr.PrevHash, hdr.PrevAppHash, hdr.ValidatorSetHash, hdr.NetworkParamsHash,
					stamp, []*ktypes.Transaction{tx})
				blk, err := ktypes.DecodeBlock(ktypes.EncodeBlock(sent))
				require.NoError(t, err)
				val.NotifyBlockProposal(blk, leader.pubKey.Bytes(), nil)
				for {
					select {
					case ack := <-acks:
						if ack.BlkHash == blk.Hash() { // not an answer sent again
							return ack
						}
					case <-time.After(10 * time.Second):
						t.Fatal("the validator did not answer")
					}
				}
			}

			tx, err := ktypes.CreateTransaction(&ktypes.ActionExecution{Action: "act"}, config.DefaultGenesisConfig().ChainID, 1)
			require.NoError(t, err)
			require.NoError(t, tx.Sign(auth.GetUserSigner(newKey(t))))
			wrong := *tx
			wrong.Signature = &auth.Signature{Type: tx.Signature.Type, Data: make([]byte, len(tx.Signature.Data))}

			ack := propose(&wrong)
			require.Equal(t, tc.verified, !ack.ACK)
			if tc.verified {
				require.Equal(t, types.NackStatusInvalidBlock, *ack.NackStatus)
				_, status, _ := val.info()
				require.Equal(t, Committed, status, "the block was not taken up")
			}
			require.True(t, propose(tx).ACK)
		})
	}
}
