package db

import (
	"fmt"
	"sync/atomic"
)

var assetSavepointSeq atomic.Int64

// RunInTx runs fn inside one transaction with the company-scope mutation lock
// held (serialising it with scope/attribution writes). Nested calls join the
// existing transaction so the upsert helpers and metadata updates commit or
// roll back together.
func (s *AssetStore) RunInTx(fn func(*AssetStore) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	touched := []int64{}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx, scopeAutoApprove: s.scopeAutoApprove, touched: &touched}
	if err := fn(scoped); err != nil {
		return err
	}
	scoped.autoAssignTouched()
	return tx.Commit()
}

// RunInSavepoint runs fn inside a savepoint on the active transaction. A failed
// record rolls back only its own writes instead of poisoning the outer tx
// (PostgreSQL aborts the entire transaction on any statement error).
func (s *AssetStore) RunInSavepoint(fn func(*AssetStore) error) error {
	if s.tx == nil {
		return fmt.Errorf("RunInSavepoint requires an active transaction")
	}
	name := fmt.Sprintf("pj_asset_sp_%d", assetSavepointSeq.Add(1))
	if _, err := s.tx.Exec("SAVEPOINT " + name); err != nil {
		return err
	}
	if err := fn(s); err != nil {
		_, _ = s.tx.Exec("ROLLBACK TO SAVEPOINT " + name)
		_, _ = s.tx.Exec("RELEASE SAVEPOINT " + name)
		return err
	}
	if _, err := s.tx.Exec("RELEASE SAVEPOINT " + name); err != nil {
		return err
	}
	return nil
}
