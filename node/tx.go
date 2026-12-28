package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/trufnetwork/kwil-db/node/types"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

var (
	ErrNotFound        = errors.New("resource not available")
	ErrTxNotFound      = types.ErrTxNotFound
	ErrTxAlreadyExists = types.ErrTxAlreadyExists
	ErrBlkNotFound     = types.ErrBlkNotFound
	ErrNoResponse      = types.ErrNoResponse
)

const (
	defaultTxAnnTimeout = 5 * time.Second // time to Write tx ann to peer
)

var (
	defaultTxAnnRespTimeout = defaultTxAnnTimeout // time to wait for get response or a hangup
)

func getTx(ctx context.Context, txHash types.Hash, peer peer.ID, host host.Host, readLimit int64) ([]byte, error) {
	resID, _ := newTxHashReq(txHash).MarshalBinary()
	rawTx, err := requestFrom(ctx, host, peer, resID, ProtocolIDTx, readLimit)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, errors.Join(err, ErrTxNotFound)
		}
		return nil, fmt.Errorf("tx get request failed: %v", err)
	}
	return rawTx, nil
}

func requestTx(rw io.ReadWriter, reqMsg []byte, readLimit int64) ([]byte, error) {
	content, err := request(rw, reqMsg, readLimit)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrTxNotFound
		}
		return nil, fmt.Errorf("tx get request failed: %v", err)
	}
	return content, nil
}

// txReadLimit is how much to read of a transaction. The size the mempool goes
// by is a few bytes less than what is sent.
func (n *Node) txReadLimit() int64 {
	return n.mp.MaxTxSize() + 64
}

func (n *Node) getTx(ctx context.Context, txHash types.Hash) ([]byte, error) {
	for _, peer := range n.peers() {
		n.log.Info("requesting tx", "hash", txHash, "peer", peer)
		raw, err := getTx(ctx, txHash, peer, n.host, n.txReadLimit())
		if errors.Is(err, ErrTxNotFound) {
			n.log.Warnf("transaction not available on %v", peer)
			continue
		}
		if errors.Is(err, ErrNoResponse) {
			n.log.Warnf("no response to tx request to %v", peer)
			continue
		}
		if err != nil {
			n.log.Warnf("unexpected error from %v: %v", peer, err)
			continue
		}
		return raw, nil
	}
	return nil, ErrTxNotFound
}

func (n *Node) getTxWithRetry(ctx context.Context, txHash types.Hash, baseDelay time.Duration,
	maxAttempts int) ([]byte, error) {
	var attempts int
	for {
		raw, err := n.getTx(ctx, txHash)
		if err == nil {
			return raw, nil
		}
		n.log.Warnf("unable to retrieve tx %v (%v), waiting to retry", txHash, err)
		select {
		case <-ctx.Done():
			return nil, ErrTxNotFound
		case <-time.After(baseDelay):
		}
		baseDelay *= 2
		attempts++
		if attempts >= maxAttempts {
			return nil, ErrTxNotFound
		}
	}
}

func (n *Node) txGetStreamHandler(s network.Stream) {
	defer s.Close()

	s.SetReadDeadline(time.Now().Add(reqRWTimeout))
	var req txHashReq
	if _, err := req.ReadFrom(s); err != nil {
		n.log.Warn("bad get tx req", "error", err)
		return
	}

	txGetTimeout := defaultTxGetTimeout
	if n.blockSyncCfg != nil {
		txGetTimeout = blockSyncTimeout(n.blockSyncCfg.TxGetTimeout, defaultTxGetTimeout)
	}
	s.SetWriteDeadline(time.Now().Add(txGetTimeout))

	// first check mempool
	ntx := n.mp.Get(req.Hash)
	if ntx != nil {
		ntx.Transaction.WriteTo(s)
		return
	}

	// then confirmed tx index
	tx, _, _, _, err := n.bki.GetTx(req.Hash)
	if err != nil {
		if !errors.Is(err, types.ErrNotFound) {
			n.log.Errorf("unexpected GetTx error: %v", err)
		}
		s.Write(noData) // don't have it
	} else {
		tx.WriteTo(s)
	}

	// NOTE: response could also include conf/unconf or block height (-1 or N)
}
