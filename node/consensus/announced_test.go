//go:build pglive

package consensus

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/core/crypto"
	ktypes "github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/types"
)

// sentryNet is a sentry at height 1 whose event loop is running, and the
// blocks its peers have. Its catch-up timer does not fire during a test.
type sentryNet struct {
	ce     *ConsensusEngine
	bp     *testBlockProcessor
	blocks map[int64]*ktypes.Block
	key    crypto.PrivateKey // the one validator's

	noVotes atomic.Bool // peers answer with blocks that have no votes

	mtx   sync.Mutex
	asked []int64 // the heights the sentry asked its peers for
}

// newSentryNet makes blocks 2 to best. onFetch, if not nil, runs before a
// request is answered, and an error it returns is the answer.
func newSentryNet(t *testing.T, best int64, onFetch func(height int64) error) *sentryNet {
	t.Helper()
	sn := &sentryNet{key: newKey(t), blocks: make(map[int64]*ktypes.Block)}
	pub := sn.key.Public()
	sn.bp = &testBlockProcessor{validators: []*ktypes.Validator{{
		AccountID: ktypes.AccountID{Identifier: pub.Bytes(), KeyType: pub.Type()},
		Power:     1,
	}}}
	ce := committingEngine(t, sn.bp, func(_ context.Context, h int64) (types.Hash, []byte, *ktypes.CommitInfo, int64, func(), error) {
		sn.mtx.Lock()
		sn.asked = append(sn.asked, h)
		sn.mtx.Unlock()
		if onFetch != nil {
			if err := onFetch(h); err != nil {
				return types.Hash{}, nil, nil, 0, nil, err
			}
		}
		blk := sn.blocks[h]
		if blk == nil {
			return types.Hash{}, nil, nil, 0, nil, types.ErrBlkNotFound
		}
		ci := sn.commitInfo(t, blk)
		if sn.noVotes.Load() {
			ci.Votes = nil
		}
		return blk.Hash(), ktypes.EncodeBlock(blk), ci, best, func() {}, nil
	})
	sn.ce = ce
	ce.updateValidatorSetAndRole()
	ce.stateInfo.hasBlock.Store(1)

	prev := ce.state.lc.blkHash
	for h := int64(2); h <= best; h++ {
		blk := ktypes.NewBlock(h, prev, ktypes.Hash{}, ce.validatorSetHash(),
			sn.bp.ConsensusParams().Hash(), time.Unix(1729723555+h, 0), nil)
		sn.blocks[h], prev = blk, blk.Hash()
	}

	ce.catchupTimeout = time.Hour
	ce.catchupTicker = time.NewTicker(ce.catchupTimeout)
	ce.blkAnnInterval, ce.blkProposalInterval = time.Hour, time.Hour
	ce.msgChan = make(chan consensusMessage, 1)
	ce.behind = make(chan struct{}, 1)
	return sn
}

// run runs the event loop until the test ends.
func (sn *sentryNet) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- sn.ce.runConsensusEventLoop(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	})
}

func (sn *sentryNet) commitInfo(t *testing.T, blk *ktypes.Block) *ktypes.CommitInfo {
	return signedBy(t, blk.Hash(), ktypes.Hash{}, sn.key)
}

// announce is what the node does with an announcement of the block at height,
// and reports whether the sentry took it.
func (sn *sentryNet) announce(t *testing.T, height int64) bool {
	t.Helper()
	blk := sn.blocks[height]
	ci := sn.commitInfo(t, blk)
	if !sn.ce.AcceptCommit(height, blk.Hash(), blk.Header, ci, nil) {
		return false
	}
	sn.ce.NotifyBlockCommit(blk, ci, blk.Hash(), nil)
	return true
}

func (sn *sentryNet) requireHeight(t *testing.T, height int64) {
	t.Helper()
	require.Eventually(t, func() bool { return sn.ce.lastCommitHeight() == height },
		5*time.Second, time.Millisecond, "the sentry did not get to block %d", height)
}

func (sn *sentryNet) heightsAsked() []int64 {
	sn.mtx.Lock()
	defer sn.mtx.Unlock()
	return append([]int64(nil), sn.asked...)
}

// A block is announced once. One announced while the sentry still runs the
// block before it is fetched as soon as that is done, and not when the
// catch-up timer fires, by which time every block since has been missed too.
func TestSentryFetchesBlocksAnnouncedWhileItRunsAnother(t *testing.T) {
	sn := newSentryNet(t, 5, nil)
	running, finish := make(chan struct{}), make(chan struct{})
	sn.bp.execute = func(n int32) (ktypes.Hash, error) {
		if n == 1 {
			close(running)
			<-finish
		}
		return ktypes.Hash{}, nil
	}
	sn.run(t)

	require.True(t, sn.announce(t, 2))
	<-running
	require.False(t, sn.announce(t, 3))
	require.False(t, sn.announce(t, 4))
	require.False(t, sn.announce(t, 3), "another peer announces it later")
	close(finish)

	sn.requireHeight(t, 4)
	require.Equal(t, []int64{3, 4}, sn.heightsAsked(), "and nothing past the last block announced")

	require.Eventually(t, func() bool { return !sn.ce.InCatchup() }, 5*time.Second, time.Millisecond)
	require.True(t, sn.announce(t, 5), "the next block is taken as it is announced")
	sn.requireHeight(t, 5)
}

// A block announced during catch-up may be one the peers were asked for just
// before they had it.
func TestSentryFetchesABlockAnnouncedDuringCatchup(t *testing.T) {
	var sn *sentryNet
	var once sync.Once
	sn = newSentryNet(t, 4, func(height int64) error {
		if height == 3 {
			once.Do(func() {
				assert.False(t, sn.announce(t, 3), "it is being fetched")
				assert.False(t, sn.announce(t, 4))
			})
		}
		return nil
	})
	sn.run(t)

	require.False(t, sn.announce(t, 3))
	sn.requireHeight(t, 4)
	require.Equal(t, []int64{2, 3, 4}, sn.heightsAsked())
}

// A peer announces a block on before it has run it, and until then it cannot
// be asked for it by height.
func TestSentryAsksAgainForAnAnnouncedBlockNoPeerHasYet(t *testing.T) {
	var asked atomic.Int32
	sn := newSentryNet(t, 3, func(height int64) error {
		if height == 3 && asked.Add(1) <= 2 {
			return types.ErrBlkNotFound
		}
		return nil
	})
	sn.run(t)

	require.False(t, sn.announce(t, 3))
	sn.requireHeight(t, 3)
	require.Equal(t, []int64{2, 3, 3, 3}, sn.heightsAsked())
}

// The next block may still be on its way from the peer that announced it when
// the one after it is announced. If no peer answers when asked for it, the
// sentry takes the one that arrives.
func TestSentryTakesABlockThatArrivesWhilePeersDoNotAnswer(t *testing.T) {
	var arrived atomic.Bool
	sn := newSentryNet(t, 3, func(height int64) error {
		if height == 2 || !arrived.Load() {
			return errors.New("all peers failed")
		}
		return nil
	})
	sn.run(t)
	blk := sn.blocks[2]
	ci := sn.commitInfo(t, blk)

	require.True(t, sn.ce.AcceptCommit(2, blk.Hash(), blk.Header, ci, nil))
	require.False(t, sn.announce(t, 3))
	require.Eventually(t, func() bool { return len(sn.heightsAsked()) > 0 }, 5*time.Second, time.Millisecond)
	arrived.Store(true)
	sn.ce.NotifyBlockCommit(blk, ci, blk.Hash(), nil)
	sn.requireHeight(t, 3)
}

// The same when a peer does answer, but with a block that is not committed.
func TestSentryTakesABlockThatArrivesWhileAPeerAnswersWithABadOne(t *testing.T) {
	sn := newSentryNet(t, 3, nil)
	sn.noVotes.Store(true)
	sn.run(t)
	blk := sn.blocks[2]
	ci := sn.commitInfo(t, blk)

	require.True(t, sn.ce.AcceptCommit(2, blk.Hash(), blk.Header, ci, nil))
	require.False(t, sn.announce(t, 3))
	require.Eventually(t, func() bool { return len(sn.heightsAsked()) > 0 }, 5*time.Second, time.Millisecond)
	sn.ce.NotifyBlockCommit(blk, ci, blk.Hash(), nil)
	sn.requireHeight(t, 2)
	sn.noVotes.Store(false)
	sn.requireHeight(t, 3)
}

// A block that keeps failing to run ends the node only when the catch-up timer
// has had its turn, so a cause that lasts some seconds does not.
func TestSentryRunsAnAnnouncedBlockAgainLater(t *testing.T) {
	sn := newSentryNet(t, 3, nil)
	sn.bp.execute = func(n int32) (ktypes.Hash, error) {
		if n <= 1+applyRetries {
			return ktypes.Hash{}, errors.New("canceling statement")
		}
		return ktypes.Hash{}, nil
	}
	sn.run(t)

	require.False(t, sn.announce(t, 3))
	sn.requireHeight(t, 3)
}

// A validator gets blocks as proposals and has its own way to catch up.
func TestOnlySentriesNoteAnnouncedBlocks(t *testing.T) {
	sn := newSentryNet(t, 3, nil)
	sn.ce.role.Store(types.RoleValidator)
	require.False(t, sn.announce(t, 3))
	require.Zero(t, sn.ce.announced.Load())
}

// When no peer ever has the block, the sentry leaves it to the catch-up timer,
// and the next block announced starts over.
func TestSentryStopsAskingForAnAnnouncedBlockNoPeerHas(t *testing.T) {
	var have atomic.Bool
	sn := newSentryNet(t, 3, func(height int64) error {
		if !have.Load() {
			return types.ErrBlkNotFound
		}
		return nil
	})
	sn.ce.catchupTimeout = time.Second // the ticker's hour stands
	sn.run(t)

	require.False(t, sn.announce(t, 3))
	require.Eventually(t, func() bool { return sn.ce.announced.Load() == 0 }, 5*time.Second, time.Millisecond)
	asked := sn.heightsAsked()
	require.Equal(t, []int64{2, 2, 2}, asked)

	have.Store(true)
	require.False(t, sn.announce(t, 3))
	sn.requireHeight(t, 3)
}

// Once a height is noted, more announcements up to it do not start a catch-up
// each, since those are not checked.
func TestSentryIsNotKeptInCatchupByRepeatedAnnouncements(t *testing.T) {
	sn := newSentryNet(t, 3, func(int64) error { return types.ErrBlkNotFound })
	sn.run(t)

	require.False(t, sn.announce(t, 3))
	require.Eventually(t, func() bool { return len(sn.heightsAsked()) == 1 }, 5*time.Second, time.Millisecond)
	for range 50 {
		require.False(t, sn.ce.AcceptCommit(3, ktypes.Hash{9}, sn.blocks[3].Header, &ktypes.CommitInfo{}, nil))
		time.Sleep(time.Millisecond)
	}
	require.LessOrEqual(t, len(sn.heightsAsked()), 2, "only the sentry's own second try")
}

// A leader update for the next height is not applied when the block at that
// height has been announced: the network went on without it.
func TestSentryAppliesNoLeaderUpdateForAnAnnouncedBlock(t *testing.T) {
	var sn *sentryNet
	var before, at4 crypto.PublicKey
	sn = newSentryNet(t, 4, func(height int64) error {
		switch height {
		case 3:
			sn.announce(t, 4)
		case 4:
			at4 = sn.ce.leader
		}
		return nil
	})
	before = sn.ce.leader
	sn.ce.leaderFile = filepath.Join(t.TempDir(), "leader.json")
	require.NoError(t, sn.ce.storeLeaderUpdates(&leaderUpdate{Candidate: sn.key.Public(), Height: 4}))
	sn.run(t)

	require.False(t, sn.announce(t, 3))
	require.Eventually(t, func() bool { return sn.ce.getLeaderUpdates() == nil }, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 4, sn.ce.lastCommitHeight())
	require.True(t, before.Equals(at4))
}

// Only a block that the validators committed starts a catch-up, since any peer
// can send an announcement.
func TestSentryIgnoresAnnouncementsWithoutTheValidatorsVotes(t *testing.T) {
	sn := newSentryNet(t, 3, nil)
	sn.run(t)
	blk := sn.blocks[3]
	id, ci := blk.Hash(), sn.commitInfo(t, blk)

	for name, accept := range map[string]func() bool{
		"votes of others": func() bool {
			return sn.ce.AcceptCommit(3, id, blk.Header, signedBy(t, id, ktypes.Hash{}, newKey(t)), nil)
		},
		"no votes": func() bool {
			return sn.ce.AcceptCommit(3, id, blk.Header, &ktypes.CommitInfo{}, nil)
		},
		"another height than the header's": func() bool {
			return sn.ce.AcceptCommit(1000, id, blk.Header, ci, nil)
		},
		"a header other than the one voted for": func() bool {
			hdr := *blk.Header
			hdr.Height = 1000
			return sn.ce.AcceptCommit(1000, id, &hdr, ci, nil)
		},
		"one vote many times": func() bool {
			return sn.ce.AcceptCommit(3, id, blk.Header, signedBy(t, id, ktypes.Hash{}, sn.key, sn.key), nil)
		},
	} {
		require.False(t, accept(), name)
	}
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, sn.heightsAsked())
	require.EqualValues(t, 1, sn.ce.lastCommitHeight())
}
