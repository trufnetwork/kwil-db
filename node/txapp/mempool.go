package txapp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"github.com/trufnetwork/kwil-db/common"
	"github.com/trufnetwork/kwil-db/core/crypto/auth"
	"github.com/trufnetwork/kwil-db/core/log"
	"github.com/trufnetwork/kwil-db/core/types"
	authExt "github.com/trufnetwork/kwil-db/extensions/auth"
	"github.com/trufnetwork/kwil-db/node/types/sql"
	"github.com/trufnetwork/kwil-db/node/voting"
)

type mempool struct {
	accountMgr   Accounts
	validatorMgr Validators

	accounts map[string]*types.Account
	acctsMtx sync.Mutex // protects accounts

	nodeIdent auth.Signer
	log       log.Logger
}

// accountInfo retrieves the account info from the mempool state or the account store.
func (m *mempool) accountInfo(ctx context.Context, tx sql.Executor, acctID *types.AccountID) (*types.Account, error) {
	id, err := acctID.MarshalBinary()
	if err != nil {
		return nil, err
	}

	if acctInfo, ok := m.accounts[string(id)]; ok {
		return acctInfo, nil // there are unconfirmed txs for this account
	}

	// get account from account store
	acct, err := m.accountMgr.GetAccount(ctx, tx, acctID)
	if err != nil {
		return nil, err
	}

	m.accounts[string(id)] = acct
	m.log.Debug("added new account to mempool records", "account", acctID, "nonce", acct.Nonce, "balance", acct.Balance)

	return acct, nil
}

// accountInfoSafe is wraps accountInfo in a mutex lock.
func (m *mempool) accountInfoSafe(ctx context.Context, tx sql.Executor, acctID *types.AccountID) (*types.Account, error) {
	m.acctsMtx.Lock()
	defer m.acctsMtx.Unlock()

	return m.accountInfo(ctx, tx, acctID)
}

// errArgsNotDecodable is returned when an action call's arguments do not decode.
var errArgsNotDecodable = errors.New("transaction arguments do not decode")

var (
	errTooManyCalls   = errors.New("too many calls in one transaction")
	errRawNotForOwner = errors.New("only the database owner can send raw statements")
	errVoteNonce      = errors.New("an epoch vote must have nonce 0")
)

// isMain reports whether a transaction's namespace is the main one, which is also the default.
func isMain(namespace string) bool {
	return namespace == "" || strings.EqualFold(namespace, "main")
}

// maxCalls is how many times one execute transaction may call its action. sdk-js sends one
// insert_records call per record, so that action gets more room.
func maxCalls(namespace, action string) int {
	if isMain(namespace) && strings.ToLower(action) == "insert_records" {
		return 100
	}
	return 1
}

// checkRawSender refuses a raw statement from anyone but the database owner. Like maxCalls, it is
// a mempool rule and does not change consensus.
func checkRawSender(ctx *common.TxContext, dbTx sql.Executor) error {
	res, err := dbTx.Execute(ctx.Ctx, "SELECT user_identifier FROM info.user_roles WHERE role_name = 'owner'")
	if err != nil {
		return err
	}
	for _, row := range res.Rows {
		if owner, ok := row[0].(string); ok && strings.EqualFold(owner, ctx.Caller) {
			return nil
		}
	}
	return errRawNotForOwner
}

// checkArgsDecode decodes the arguments of an execute or maa_exec payload the
// way the route does when the transaction runs in a block. A transaction whose
// arguments fail here would only fail in the block, so it is not admitted, and
// a node that cannot decode such a value never sees it in a block. It also refuses
// an execute payload with too many calls.
func checkArgsDecode(tx *types.Transaction) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("decoding arguments panicked: %v", p)
		}
	}()
	switch tx.Body.PayloadType {
	case types.PayloadTypeExecute:
		action := &types.ActionExecution{}
		if action.UnmarshalBinary(tx.Body.Payload) != nil {
			return nil // the route fails it with an encoding error, without decoding
		}
		if n, limit := len(action.Arguments), maxCalls(action.Namespace, action.Action); n > limit {
			return fmt.Errorf("%w: %d, limit %d", errTooManyCalls, n, limit)
		}
		for _, arg := range action.Arguments {
			for _, val := range arg {
				if v, err := val.Decode(); err != nil {
					return err
				} else if isOtherNonceVote(action.Namespace, action.Action, v) {
					return errVoteNonce
				}
			}
		}
	case types.PayloadTypeMAAExec:
		payload := &types.MAAExec{}
		if payload.UnmarshalBinary(tx.Body.Payload) != nil {
			return nil // the route fails it with an encoding error, without decoding
		}
		for _, val := range payload.Arguments {
			if v, err := val.Decode(); err != nil {
				return err
			} else if isOtherNonceVote(payload.Namespace, payload.Action, v) {
				return errVoteNonce
			}
		}
	}
	return nil
}

// isOtherNonceVote reports whether arg is the nonce of a bridge epoch vote, its only integer
// argument, and is not 0. Only votes with nonce 0 confirm an epoch. A bridge has a namespace of
// its own, never main. Like maxCalls, this is a mempool rule and does not change consensus.
func isOtherNonceVote(namespace, action string, arg any) bool {
	nonce, ok := arg.(*int64)
	return ok && *nonce != 0 && !isMain(namespace) && strings.EqualFold(action, "vote_epoch")
}

// applyTransaction validates account specific info and applies valid transactions to the mempool state.
func (m *mempool) applyTransaction(ctx *common.TxContext, tx *types.Transaction, dbTx sql.Executor, rebroadcaster Rebroadcaster) error {
	// if the network is in a migration, there are numerous
	// transaction types we must disallow.
	// see [internal/migrations/migrations.go] for more info
	status := ctx.BlockContext.ChainContext.NetworkParameters.MigrationStatus
	inMigration := status == types.MigrationInProgress || status == types.MigrationCompleted
	activeMigration := status.Active()
	genesisMigration := status == types.GenesisMigration

	if inMigration {
		switch tx.Body.PayloadType {
		case types.PayloadTypeValidatorJoin:
			return fmt.Errorf("%w: validator join", types.ErrDisallowedInMigration)
		case types.PayloadTypeValidatorLeave:
			return fmt.Errorf("%w: validator leave", types.ErrDisallowedInMigration)
		case types.PayloadTypeValidatorApprove:
			return fmt.Errorf("%w: validator approve", types.ErrDisallowedInMigration)
		case types.PayloadTypeValidatorRemove:
			return fmt.Errorf("%w: validator remove", types.ErrDisallowedInMigration)
		case types.PayloadTypeValidatorVoteIDs:
			return fmt.Errorf("%w: validator vote ids", types.ErrDisallowedInMigration)
		case types.PayloadTypeValidatorVoteBodies:
			return fmt.Errorf("%w: validator vote bodies", types.ErrDisallowedInMigration)
		case types.PayloadTypeRawStatement:
			return fmt.Errorf("%w: raw statement", types.ErrDisallowedInMigration)
		case types.PayloadTypeTransfer:
			return fmt.Errorf("%w: transfer", types.ErrDisallowedInMigration)
		}
	}

	// MAAExec is height-gated by the maa_activation_height network
	// parameter. Rejecting at admission keeps pre-activation transactions
	// out of mempools and therefore out of blocks; the route's PreTx
	// enforces the same rule at execution as defense in depth.
	if tx.Body.PayloadType == types.PayloadTypeMAAExec {
		if _, err := maaExecActivationGate(ctx); err != nil {
			return err
		}
	}

	// Arguments that do not decode would fail the transaction in the block.
	// Refusing them here keeps them out of blocks altogether.
	if err := checkArgsDecode(tx); errors.Is(err, errTooManyCalls) || errors.Is(err, errVoteNonce) {
		return err
	} else if err != nil {
		return fmt.Errorf("%w: %v", errArgsNotDecodable, err)
	}

	if tx.Body.PayloadType == types.PayloadTypeRawStatement {
		if err := checkRawSender(ctx, dbTx); err != nil {
			return err
		}
	}

	// Migration proposals and its approvals are not allowed once the migration is approved
	if tx.Body.PayloadType == types.PayloadTypeCreateResolution {
		res := &types.CreateResolution{}
		if err := res.UnmarshalBinary(tx.Body.Payload); err != nil {
			return err
		}
		if (activeMigration || genesisMigration) && res.Resolution.Type == voting.StartMigrationEventType {
			return fmt.Errorf("%w: migration resolutions", types.ErrDisallowedInMigration)
		}
	}

	if tx.Body.PayloadType == types.PayloadTypeApproveResolution {
		res := &types.ApproveResolution{}
		if err := res.UnmarshalBinary(tx.Body.Payload); err != nil {
			return err
		}

		resolution, err := resolutionByID(ctx.Ctx, dbTx, res.ResolutionID)
		if err != nil {
			return errors.New("migration proposal not found")
		}

		// check if resolution is a migration resolution
		if (activeMigration || genesisMigration) && resolution.Type == voting.StartMigrationEventType {
			return errors.New("approving migration resolutions are not allowed during migration")
		}
	}

	// seems like maybe this should go in the switch statement below,
	// but I put it here to avoid extra db call for account info
	if tx.Body.PayloadType == types.PayloadTypeValidatorVoteIDs {
		keyType, err := authExt.GetAuthenticatorKeyType(tx.Signature.Type)
		if err != nil {
			return fmt.Errorf("invalid key type: %w", err)
		}

		power, err := m.validatorMgr.GetValidatorPower(ctx.Ctx, tx.Sender, keyType)
		if err != nil {
			return err
		}

		if power == 0 {
			return errors.New("only validators can submit validator vote transactions")
		}

		// reject the transaction if the number of voteIDs exceeds the limit
		voteID := &types.ValidatorVoteIDs{}
		err = voteID.UnmarshalBinary(tx.Body.Payload)
		if err != nil {
			return err
		}
		if maxVotes := ctx.BlockContext.ChainContext.NetworkParameters.MaxVotesPerTx; (int64)(len(voteID.ResolutionIDs)) > maxVotes {
			return fmt.Errorf("number of voteIDs exceeds the limit of %d", maxVotes)
		}
	}

	if tx.Body.PayloadType == types.PayloadTypeValidatorVoteBodies {
		// not sure if this is the right error code
		return errors.New("validator vote bodies can not enter the mempool, and can only be submitted during block proposal")
	}

	// get sender account identifier
	acctID, err := TxSenderAcctID(tx)
	if err != nil {
		return err
	}

	m.acctsMtx.Lock()
	defer m.acctsMtx.Unlock()

	// get account info from mempool state or account store
	acct, err := m.accountInfo(ctx.Ctx, dbTx, acctID)
	if err != nil {
		return err
	}

	// reject the transactions from unfunded user accounts in gasEnabled mode
	if !ctx.BlockContext.ChainContext.NetworkParameters.DisabledGasCosts && acct.Nonce == 0 && acct.Balance.Sign() == 0 {
		delete(m.accounts, string(tx.Sender))
		return types.ErrInsufficientBalance
	}

	// It is normally permissible to accept a transaction with the same nonce as
	// a tx already in mempool (but not in a block), however without gas we
	// would not want to allow that since there is no criteria for selecting the
	// one to mine (normally higher fee).
	if tx.Body.Nonce != uint64(acct.Nonce)+1 {
		// If the transaction with invalid nonce is a ValidatorVoteIDs transaction,
		// then mark the events for rebroadcast before discarding the transaction
		// as the votes for these events are not yet received by the network.

		// Check if the transaction is from the local node and is a ValidatorVoteIDs transaction
		if tx.Body.PayloadType == types.PayloadTypeValidatorVoteIDs &&
			tx.Signature.Type == m.nodeIdent.AuthType() &&
			bytes.Equal(tx.Sender, m.nodeIdent.CompactID()) {
			// Mark these ids for rebroadcast
			voteID := &types.ValidatorVoteIDs{}
			err = voteID.UnmarshalBinary(tx.Body.Payload)
			if err != nil {
				return err
			}

			err = rebroadcaster.MarkRebroadcast(ctx.Ctx, voteID.ResolutionIDs)
			if err != nil {
				return err
			}
		}
		return fmt.Errorf("%w for account %s: got %d, expected %d",
			types.ErrInvalidNonce, hex.EncodeToString(tx.Sender),
			tx.Body.Nonce, acct.Nonce+1)
	}

	spend := big.NewInt(0).Set(tx.Body.Fee) // NOTE: this could be the fee *limit*, but it depends on how the modules work

	switch tx.Body.PayloadType {
	case types.PayloadTypeTransfer:
		transfer := &types.Transfer{}
		err = transfer.UnmarshalBinary(tx.Body.Payload)
		if err != nil {
			return err
		}

		amt := transfer.Amount
		if amt.Cmp(&big.Int{}) < 0 {
			return errors.Join(types.ErrInvalidAmount, errors.New("negative transfer not permitted"))
		}

		if amt.Cmp(acct.Balance) > 0 {
			return types.ErrInsufficientBalance
		}

		spend.Add(spend, amt)
	}

	// We'd check balance against the total spend (fees plus value sent) if we
	// know gas is enabled. Transfers must be funded regardless of transaction
	// gas requirement:

	// if spend.Cmp(acct.balance) > 0 {
	// 	return errors.New("insufficient funds")
	// }

	// Since we're not yet operating with different policy depending on whether
	// gas is enabled for the chain, we're just going to reduce the account's
	// pending balance, but no lower than zero. Tx execution will handle it.
	if spend.Cmp(acct.Balance) > 0 {
		acct.Balance.SetUint64(0)
	} else {
		acct.Balance.Sub(acct.Balance, spend)
	}

	// Account nonces and spends tracked by mempool should be incremented only for the
	// valid transactions. This is to avoid the case where mempool rejects a transaction
	// due to insufficient balance, but the account nonce and spend are already incremented.
	// Due to which it accepts the next transaction with nonce+1, instead of nonce
	// (but Tx with nonce is never pushed to the consensus pool).
	acct.Nonce = int64(tx.Body.Nonce)

	m.log.Debug("applied transaction to mempool state", "account", log.LazyHex(tx.Sender),
		"nonce", acct.Nonce, "balance", acct.Balance)

	return nil
}

// reset clears the in-memory unconfirmed account states.
// This should be done at the end of block commit.
func (m *mempool) reset() {
	m.acctsMtx.Lock()
	defer m.acctsMtx.Unlock()

	m.accounts = make(map[string]*types.Account)
}
