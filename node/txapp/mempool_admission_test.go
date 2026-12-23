package txapp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
	"github.com/trufnetwork/kwil-db/node/types/sql"
)

type ownerDB struct{ owner string }

func (o ownerDB) Execute(context.Context, string, ...any) (*sql.ResultSet, error) {
	if o.owner == "" {
		return &sql.ResultSet{}, nil
	}
	return &sql.ResultSet{Columns: []string{"user_identifier"}, Rows: [][]any{{o.owner}}}, nil
}

func TestMempoolCallsAndRawStatements(t *testing.T) {
	const owner, other = "0xAbC0000000000000000000000000000000000001", "0x0000000000000000000000000000000000000002"
	privkey, pubkey, err := crypto.GenerateSecp256k1Key(nil)
	require.NoError(t, err)

	exec := func(namespace, action string, calls int) types.Payload {
		return &types.ActionExecution{Namespace: namespace, Action: action, Arguments: make([][]*types.EncodedValue, calls)}
	}
	raw := &types.RawStatement{Statement: "SELECT 1;"}
	args := func(vals ...any) (enc []*types.EncodedValue) {
		for _, v := range vals {
			e, err := types.EncodeValue(v)
			require.NoError(t, err)
			enc = append(enc, e)
		}
		return enc
	}
	vote := func(namespace, action string, nonce int64) types.Payload {
		return &types.ActionExecution{Namespace: namespace, Action: action, Arguments: [][]*types.EncodedValue{args(types.NewUUIDV5([]byte("epoch")), nonce, make([]byte, 65))}}
	}
	for _, c := range []struct {
		name, owner, caller string
		payload             types.Payload
		err                 error
	}{
		{"one call", owner, other, exec("main", "some_action", 1), nil},
		{"no arguments", owner, other, exec("", "some_action", 0), nil},
		{"two calls", owner, other, exec("main", "some_action", 2), errTooManyCalls},
		{"two calls from the owner", owner, owner, exec("main", "some_action", 2), errTooManyCalls},
		{"100 records", owner, other, exec("main", "insert_records", 100), nil},
		{"100 records, other case", owner, other, exec("MAIN", "Insert_Records", 100), nil},
		{"101 records", owner, other, exec("", "insert_records", 101), errTooManyCalls},
		{"insert_records of another namespace", owner, other, exec("other", "insert_records", 2), errTooManyCalls},
		{"insert_records with a look-alike letter", owner, other, exec("main", "in\u017fert_records", 2), errTooManyCalls},
		{"raw statement", owner, other, raw, errRawNotForOwner},
		{"raw statement without an owner", "", other, raw, errRawNotForOwner},
		{"raw statement from the owner", owner, owner, raw, nil},
		{"raw statement from the owner, other case", owner, "0xabc0000000000000000000000000000000000001", raw, nil},
		{"epoch vote", owner, other, vote("bridge", "vote_epoch", 0), nil},
		{"epoch vote with another nonce", owner, other, vote("bridge", "vote_epoch", 7), errVoteNonce},
		{"epoch vote with another nonce, other case", owner, owner, vote("BRIDGE", "Vote_Epoch", 7), errVoteNonce},
		{"epoch vote through an agent address", owner, other, &types.MAAExec{Namespace: "bridge", Action: "vote_epoch", Arguments: args(int64(7))}, errVoteNonce},
		{"action of the same name in main", owner, other, vote("main", "vote_epoch", 7), nil},
		{"action of the same name in the default namespace", owner, other, vote("", "vote_epoch", 7), nil},
		{"integer argument of another action", owner, other, vote("bridge", "list_epochs", 7), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := c.payload.MarshalBinary()
			require.NoError(t, err)
			tx := newTx(t, 1, "A")
			tx.Body.PayloadType, tx.Body.Payload = c.payload.Type(), b
			m := &mempool{accounts: map[string]*types.Account{}, accountMgr: &mockAccount{}, log: log.DiscardLogger, nodeIdent: auth.GetNodeSigner(privkey)}
			err = m.applyTransaction(&common.TxContext{Ctx: context.Background(), Caller: c.caller, BlockContext: &common.BlockContext{Height: 1,
				ChainContext: &common.ChainContext{NetworkParameters: &types.NetworkParameters{Leader: types.PublicKey{PublicKey: pubkey}, DisabledGasCosts: true, MAAActivationHeight: 1}},
			}}, tx, ownerDB{c.owner}, &mockRebroadcast{})
			require.ErrorIs(t, err, c.err)
			if c.err != nil {
				require.Empty(t, m.accounts, "a refused transaction must not use up the sender's nonce")
			}
		})
	}
}
