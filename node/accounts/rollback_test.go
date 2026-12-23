package accounts

import (
	"context"
	"math/big"
	"testing"

	"github.com/decred/dcrd/container/lru"
	"github.com/stretchr/testify/require"

	"github.com/trufnetwork/kwil-db/core/crypto"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
)

// TestRollbackClearsRecords checks that an account is read from the database
// again after a rollback.
func TestRollbackClearsRecords(t *testing.T) {
	ctx := context.Background()
	id := &types.AccountID{Identifier: []byte("account"), KeyType: crypto.KeyTypeSecp256k1}
	a := &Accounts{
		records: lru.NewMap[string, *types.Account](10),
		updates: make(map[string]*types.Account),
		log:     log.DiscardLogger,
	}
	db := newDB()
	db.accts[acctMapKey(id)] = &types.Account{ID: id, Nonce: 5, Balance: big.NewInt(1)}

	acct, err := a.GetAccount(ctx, db, id)
	require.NoError(t, err)
	require.EqualValues(t, 5, acct.Nonce)

	db.accts[acctMapKey(id)].Nonce = 4
	a.Rollback()

	acct, err = a.GetAccount(ctx, db, id)
	require.NoError(t, err)
	require.EqualValues(t, 4, acct.Nonce)
}
