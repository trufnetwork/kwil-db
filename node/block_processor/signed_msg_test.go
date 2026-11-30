package blockprocessor

import (
	"context"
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
	nodetypes "github.com/trufnetwork/kwil-db/node/types"
)

// TestVerifyTransactionSignedMsgFormats signs transactions with an Ethereum
// personal_sign signer in the "concat" and "concat_line" formats and checks
// them with verifyTransaction, the signature check checkTx runs before a
// transaction enters the mempool.
func TestVerifyTransactionSignedMsgFormats(t *testing.T) {
	const chainID = "tn-v2.1"

	privKey, _, err := crypto.GenerateSecp256k1Key(nil)
	require.NoError(t, err)
	signer := &auth.EthPersonalSigner{Key: *privKey.(*crypto.Secp256k1PrivateKey)}

	newTx := func(ser types.SignedMsgSerializationType) *types.Transaction {
		return &types.Transaction{
			Body: &types.TransactionBody{
				Description: "TN SDK - Executing method on stream: eth_usdc_bridge_tokens",
				Payload:     []byte("tn-golden-payload"),
				PayloadType: types.PayloadTypeExecute,
				Fee:         big.NewInt(0),
				Nonce:       12,
				ChainID:     chainID,
			},
			Serialization: ser,
		}
	}

	// decode returns the transaction as a node receives it from a peer or an
	// RPC client.
	decode := func(t *testing.T, tx *types.Transaction) *types.Transaction {
		var got types.Transaction
		require.NoError(t, got.UnmarshalBinary(tx.Bytes()))
		return &got
	}

	t.Run("concat_line passes", func(t *testing.T) {
		tx := newTx(types.SignedMsgConcatLine)
		require.NoError(t, tx.Sign(signer))

		msg, err := tx.SerializeMsg()
		require.NoError(t, err)
		require.Equal(t, "TN SDK - Executing method on stream: eth_usdc_bridge_tokens | PayloadType: execute | PayloadDigest: 9edeb643bf00126a3774bb03e45fcbfdfd1955f4 | Fee: 0 | Nonce: 12 | Kwil Chain ID: tn-v2.1", string(msg))

		require.NoError(t, verifyTransaction(decode(t, tx)))
	})

	t.Run("concat passes", func(t *testing.T) {
		tx := newTx(types.SignedMsgConcat)
		require.NoError(t, tx.Sign(signer))
		require.NoError(t, verifyTransaction(decode(t, tx)))
	})

	t.Run("concat signature labelled concat_line fails", func(t *testing.T) {
		tx := newTx(types.SignedMsgConcat)
		require.NoError(t, tx.Sign(signer))
		tx.Serialization = types.SignedMsgConcatLine
		got := decode(t, tx)

		// The concat_line message differs from the signed concat message, so
		// the signature does not match the sender.
		require.ErrorContains(t, verifyTransaction(got), "invalid signature")

		// checkTx refuses it at the same step, before it reads any state.
		bp := &BlockProcessor{
			chainCtx:      &common.ChainContext{NetworkParameters: &types.NetworkParameters{}},
			genesisParams: &config.GenesisConfig{ChainID: chainID},
			log:           log.DiscardLogger,
		}
		err := bp.checkTx(context.Background(), nil, nodetypes.NewTx(got), 1, time.Now(), false)
		require.ErrorContains(t, err, "failed to verify the transaction: invalid signature")
	})
}
