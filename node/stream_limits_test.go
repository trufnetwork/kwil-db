package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/config"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	ktypes "github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/mempool"
	"github.com/trufnetwork/kwil-db/node/store/memstore"
	"github.com/trufnetwork/kwil-db/node/types"
)

// openStream opens a stream to a host that serves handler, and gives a channel
// that is closed when the handler returns. The hosts are connected over TCP,
// since mocknet has no deadlines.
func openStream(t *testing.T, proto protocol.ID, handler network.StreamHandler) (network.Stream, <-chan struct{}) {
	t.Helper()
	newHost := func() host.Host {
		h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
		require.NoError(t, err)
		t.Cleanup(func() { h.Close() })
		return h
	}
	server, client := newHost(), newHost()
	done := make(chan struct{})
	server.SetStreamHandler(proto, func(s network.Stream) {
		defer close(done)
		handler(s)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, client.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}))
	s, err := client.NewStream(ctx, server.ID(), proto)
	require.NoError(t, err)
	t.Cleanup(func() { s.Reset() })
	return s, done
}

func requireReturns(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler still waits for its peer")
	}
}

func limitsNode(t *testing.T) *Node {
	const short = ktypes.Duration(200 * time.Millisecond)
	before := reqRWTimeout
	reqRWTimeout = time.Duration(short)
	t.Cleanup(func() { reqRWTimeout = before })
	return &Node{
		log:             log.DiscardLogger,
		ce:              &dummyCE{},
		bki:             memstore.NewMemBS(),
		mp:              mempool.New(mempoolSz, maxTxSz),
		blkPropHandling: make(chan struct{}, 1),
		blockSyncCfg:    &config.BlockSyncConfig{BlockSendTimeout: short, TxGetTimeout: short},
	}
}

func TestStreamHandlersWaitOnlySoLongForARequest(t *testing.T) {
	n := limitsNode(t)
	for proto, handler := range map[protocol.ID]network.StreamHandler{
		ProtocolIDTx:           n.txGetStreamHandler,
		ProtocolIDBlockPropose: n.blkPropStreamHandler,
	} {
		t.Run(string(proto), func(t *testing.T) {
			s, done := openStream(t, proto, handler)
			_, err := s.Write([]byte{1}) // the start of a request, and no more
			require.NoError(t, err)
			requireReturns(t, done)
		})
	}
}

func TestTxGetWaitsOnlySoLongForItsReader(t *testing.T) {
	n := limitsNode(t)
	// More than a stream holds for a peer that does not read.
	tx := &ktypes.Transaction{
		Signature: &auth.Signature{},
		Body:      &ktypes.TransactionBody{Payload: bytes.Repeat([]byte{1}, 3_000_000)},
	}
	ntx := types.NewTx(tx)
	require.NoError(t, n.mp.Store(ntx))

	s, done := openStream(t, ProtocolIDTx, n.txGetStreamHandler)
	req, err := newTxHashReq(ntx.Hash()).MarshalBinary()
	require.NoError(t, err)
	_, err = s.Write(req)
	require.NoError(t, err)
	requireReturns(t, done)
}

func TestBlkPropWaitsOnlySoLongForTheBlock(t *testing.T) {
	n := limitsNode(t)
	s, done := openStream(t, ProtocolIDBlockPropose, n.blkPropStreamHandler)
	prop, err := blockProp{Height: 1, LeaderSig: []byte{1}, SenderPubKey: []byte{1}}.MarshalBinary()
	require.NoError(t, err)
	_, err = s.Write(prop)
	require.NoError(t, err)

	asked := make([]byte, len(getMsg))
	_, err = io.ReadFull(s, asked)
	require.NoError(t, err)
	require.Equal(t, getMsg, string(asked))
	requireReturns(t, done)
	require.Empty(t, n.blkPropHandling, "the next proposal can be handled")
}

func TestTxAnnWaitsOnlySoLongForTheTx(t *testing.T) {
	n := limitsNode(t)
	h, err := libp2p.New(libp2p.NoListenAddrs) // no other peer has it either
	require.NoError(t, err)
	t.Cleanup(func() { h.Close() })
	n.host = h

	s, done := openStream(t, ProtocolIDTxAnn, n.txAnnStreamHandler)
	ann, err := txHashAnn{blockHashReq{Hash: types.Hash{1}}}.MarshalBinary()
	require.NoError(t, err)
	_, err = s.Write(ann)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	requireReturns(t, done)
}

func TestTxAnnTakesNoMoreThanTheMempoolDoes(t *testing.T) {
	for name, tc := range map[string]struct {
		room  int64 // over the size the mempool counts for the tx
		taken bool
	}{
		"just fits": {0, true},
		"too large": {-100, false},
	} {
		t.Run(name, func(t *testing.T) {
			ntx := types.NewTx(&ktypes.Transaction{
				Signature: &auth.Signature{},
				Body:      &ktypes.TransactionBody{Payload: bytes.Repeat([]byte{1}, 10_000)},
			})
			rawTx := ntx.Bytes()
			require.Greater(t, int64(len(rawTx)), ntx.SerializeSize())

			n := limitsNode(t)
			n.blockSyncCfg = nil // time enough
			n.mp = mempool.New(mempoolSz, ntx.SerializeSize()+tc.room)
			n.txQueue = make(chan orderedTxn, 1)
			var taken bool
			n.ce = &dummyCE{queueTxHandler: func(context.Context, *types.Tx) error { taken = true; return nil }}

			s, done := openStream(t, ProtocolIDTxAnn, n.txAnnStreamHandler)
			ann, err := txHashAnn{blockHashReq{Hash: ntx.Hash()}}.MarshalBinary()
			require.NoError(t, err)
			_, err = s.Write(ann)
			require.NoError(t, err)
			_, err = io.ReadFull(s, make([]byte, len(getMsg)))
			require.NoError(t, err)
			_, err = s.Write(rawTx)
			require.NoError(t, err)
			require.NoError(t, s.CloseWrite())
			requireReturns(t, done)
			require.Equal(t, tc.taken, taken)
		})
	}
}

func TestBlkAnnReadsOnlySoMuch(t *testing.T) {
	n := limitsNode(t)
	s, done := openStream(t, ProtocolIDBlkAnn, n.blkAnnStreamHandler)
	ann := make([]byte, types.HashLen+8)
	ann = binary.AppendVarint(ann, 3*blkAnnReadLimit) // the size of the header
	go func() {
		s.Write(ann)
		s.Write(make([]byte, 2*blkAnnReadLimit))
	}()
	requireReturns(t, done)
}
