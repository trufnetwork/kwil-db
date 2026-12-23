package blockprocessor

import (
	"context"
	"crypto/sha256"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/config"
	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
	authExt "github.com/trufnetwork/kwil-db/extensions/auth"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

const signaturesChain = "with-height"

// setSignaturesHeight makes blocks of signaturesChain verified from height on.
func setSignaturesHeight(tb testing.TB, height int64) {
	SetBlockSignaturesHeight(func(chainID string) int64 {
		if chainID == signaturesChain {
			return height
		}
		return math.MaxInt64
	})
	tb.Cleanup(func() { SetBlockSignaturesHeight(nil) })
}

// receivedBlock is a block of txs as a node decodes it from a peer.
func receivedBlock(tb testing.TB, height int64, txs ...*types.Transaction) *types.Block {
	tb.Helper()
	sent := types.NewBlock(height, types.Hash{}, types.Hash{}, types.Hash{}, types.Hash{}, time.Now(), txs)
	blk, err := types.DecodeBlock(types.EncodeBlock(sent))
	require.NoError(tb, err)
	require.Equal(tb, sent.Header.MerkleRoot, blk.CalcMerkleRoot())
	return blk
}

// sha256Signer signs for the ed25519_nr authenticator.
type sha256Signer struct{ auth.Ed25519Signer }

func (s *sha256Signer) AuthType() string { return authExt.Ed25519Sha256Auth }

func (s *sha256Signer) Sign(msg []byte) (*auth.Signature, error) {
	hash := sha256.Sum256(msg)
	sig, err := s.Ed25519Signer.Sign(hash[:])
	if err != nil {
		return nil, err
	}
	sig.Type = authExt.Ed25519Sha256Auth
	return sig, nil
}

// allSigners is a signer for each registered signature type.
func allSigners(tb testing.TB) map[string]auth.Signer {
	tb.Helper()
	secp, _, err := crypto.GenerateSecp256k1Key(nil)
	require.NoError(tb, err)
	ed, _, err := crypto.GenerateEd25519Key(nil)
	require.NoError(tb, err)

	signers := map[string]auth.Signer{}
	for _, signer := range []auth.Signer{
		auth.GetUserSigner(secp),
		auth.GetNodeSigner(secp),
		auth.GetNodeSigner(ed),
		&sha256Signer{auth.Ed25519Signer{Ed25519PrivateKey: *ed.(*crypto.Ed25519PrivateKey)}},
	} {
		if authExt.IsAuthTypeValid(signer.AuthType()) { // ed25519_nr needs a build tag
			signers[signer.AuthType()] = signer
		}
	}
	require.GreaterOrEqual(tb, len(signers), 3)
	return signers
}

func signedTx(tb testing.TB, signer auth.Signer, typ types.PayloadType, ser types.SignedMsgSerializationType) *types.Transaction {
	tb.Helper()
	tx := &types.Transaction{
		Body: &types.TransactionBody{
			Description: "a description",
			Payload:     make([]byte, 500),
			PayloadType: typ,
			Fee:         big.NewInt(2_000_000_000_000_000),
			Nonce:       12,
			ChainID:     signaturesChain,
		},
		Serialization: ser,
	}
	require.NoError(tb, tx.Sign(signer))
	return tx
}

func TestVerifyTxSignaturesHeight(t *testing.T) {
	privKey, _, err := crypto.GenerateSecp256k1Key(nil)
	require.NoError(t, err)
	signer := auth.GetUserSigner(privKey)
	good := signedTx(t, signer, types.PayloadTypeExecute, types.SignedMsgConcat)
	wrong := cloneTx(good)
	wrong.Body.Nonce++

	verify := func(chainID string, height int64, txs ...*types.Transaction) error {
		bp := &BlockProcessor{genesisParams: &config.GenesisConfig{ChainID: chainID}}
		return bp.VerifyTxSignatures(receivedBlock(t, height, txs...))
	}

	require.NoError(t, verify(signaturesChain, 100, wrong), "no heights are set")

	setSignaturesHeight(t, 100)
	require.NoError(t, verify(signaturesChain, 99, good, wrong))
	require.ErrorContains(t, verify(signaturesChain, 100, good, wrong), "failed to verify transaction 1 of the block: invalid signature")
	require.ErrorContains(t, verify(signaturesChain, 101, wrong, good), "failed to verify transaction 0 of the block: invalid signature")
	require.NoError(t, verify(signaturesChain, 100, good))
	require.NoError(t, verify(signaturesChain, 101, good, good))
	require.NoError(t, verify(signaturesChain, 100), "no transactions")
	require.NoError(t, verify("other-chain", 101, wrong))
	require.NoError(t, verify("", 101, wrong))

	otherChain := cloneTx(good)
	otherChain.Body.ChainID = "other-chain"
	require.NoError(t, otherChain.Sign(signer))
	require.ErrorIs(t, verify(signaturesChain, 100, otherChain), types.ErrWrongChain)

	anyChain := cloneTx(good)
	anyChain.Body.ChainID = ""
	require.NoError(t, anyChain.Sign(signer))
	require.NoError(t, verify(signaturesChain, 100, anyChain), "the chain ID is optional, as in checkTx")
}

// TestVerifyTxSignaturesOfEveryKind puts a transaction of each signature type,
// in each message format, in a block. Each is accepted as it was signed, and
// refused with any part of it changed.
func TestVerifyTxSignaturesOfEveryKind(t *testing.T) {
	setSignaturesHeight(t, 1)
	bp := &BlockProcessor{genesisParams: &config.GenesisConfig{ChainID: signaturesChain}}

	changes := map[string]func(tx *types.Transaction){
		"payload":        func(tx *types.Transaction) { tx.Body.Payload[0]++ },
		"fee":            func(tx *types.Transaction) { tx.Body.Fee.SetInt64(1) },
		"chain ID":       func(tx *types.Transaction) { tx.Body.ChainID = "other-chain" },
		"sender":         func(tx *types.Transaction) { tx.Sender[1]++ },
		"signature":      func(tx *types.Transaction) { tx.Signature.Data[40]++ },
		"signature type": func(tx *types.Transaction) { tx.Signature.Type = "unknown" },
		"message format": func(tx *types.Transaction) { tx.Serialization = "unknown" },
		"no signature":   func(tx *types.Transaction) { tx.Signature = nil },
		"no fee":         func(tx *types.Transaction) { tx.Body.Fee = nil },
		"no body":        func(tx *types.Transaction) { tx.Body = nil },
	}

	for authType, signer := range allSigners(t) {
		for _, ser := range []types.SignedMsgSerializationType{types.SignedMsgConcat, types.SignedMsgConcatLine, types.SignedMsgDirect} {
			t.Run(authType+" "+ser.String(), func(t *testing.T) {
				for _, typ := range []types.PayloadType{types.PayloadTypeExecute, types.PayloadTypeMAAExec} {
					tx := signedTx(t, signer, typ, ser)
					require.NoError(t, bp.VerifyTxSignatures(receivedBlock(t, 1, tx)))

					if authType == auth.EthPersonalSignAuth { // wallets add 27 to the recovery ID
						wallet := cloneTx(tx)
						wallet.Signature.Data[crypto.RecoveryIDOffset] += 27
						require.NoError(t, bp.VerifyTxSignatures(receivedBlock(t, 1, wallet)))
					}

					for name, change := range changes {
						changed := cloneTx(tx)
						change(changed)
						require.Error(t, bp.VerifyTxSignatures(receivedBlock(t, 1, changed)), name)
					}
				}
			})
		}
	}
}

// TestVerifyTxSignaturesOfNodeTransactions checks that the vote transactions
// that nodes make themselves are accepted, for each type of node key.
func TestVerifyTxSignaturesOfNodeTransactions(t *testing.T) {
	setSignaturesHeight(t, 1)
	prevGetEvents := getEvents
	t.Cleanup(func() { getEvents = prevGetEvents })

	for _, keyType := range []crypto.KeyType{crypto.KeyTypeSecp256k1, crypto.KeyTypeEd25519} {
		t.Run(keyType.String(), func(t *testing.T) {
			ctx := context.Background()
			privKey, err := crypto.GeneratePrivateKey(keyType)
			require.NoError(t, err)
			_, leader, err := crypto.GenerateSecp256k1Key(nil)
			require.NoError(t, err)

			es := newMockEventStore([]*types.VotableEvent{evt1, evt2})
			getEvents = func(context.Context, sql.Executor) ([]*types.VotableEvent, error) {
				return es.getEvents(), nil
			}
			bp := &BlockProcessor{
				db:            &mockDB{},
				log:           log.DiscardLogger,
				signer:        auth.GetNodeSigner(privKey),
				txapp:         &mockTxApp{},
				events:        es,
				genesisParams: &config.GenesisConfig{ChainID: signaturesChain},
				validators: newValidatorStore([]*types.Validator{{
					AccountID: types.AccountID{Identifier: privKey.Public().Bytes(), KeyType: keyType},
					Power:     1,
				}}),
				chainCtx: &common.ChainContext{
					ChainID: signaturesChain,
					NetworkParameters: &types.NetworkParameters{
						Leader:           types.PublicKey{PublicKey: leader},
						MaxBlockSize:     6 * 1024 * 1024,
						MaxVotesPerTx:    100,
						DisabledGasCosts: true,
					},
				},
			}

			bodies, err := bp.prepareValidatorVoteBodyTx(ctx, &mockTx{}, 1, bp.chainCtx.NetworkParameters.MaxBlockSize)
			require.NoError(t, err)
			require.NotNil(t, bodies)
			ids, _, err := bp.PrepareValidatorVoteIDTx(ctx, &mockTx{})
			require.NoError(t, err)
			require.NotNil(t, ids)

			require.NoError(t, bp.VerifyTxSignatures(receivedBlock(t, 1, bodies, ids)))
		})
	}
}

// BenchmarkVerifyTxSignatures measures a block of one transaction, so that the
// result is the time per transaction.
func BenchmarkVerifyTxSignatures(b *testing.B) {
	setSignaturesHeight(b, 1)
	bp := &BlockProcessor{genesisParams: &config.GenesisConfig{ChainID: signaturesChain}}
	for authType, signer := range allSigners(b) {
		blk := receivedBlock(b, 1, signedTx(b, signer, types.PayloadTypeExecute, types.SignedMsgConcat))
		b.Run(authType, func(b *testing.B) {
			for range b.N {
				if err := bp.VerifyTxSignatures(blk); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
