package db

import (
	"database/sql"
	"strconv"
)

// taskCleanupApprovalKey scopes the one-shot cleanup approval to one task.
func taskCleanupApprovalKey(taskID int64) string {
	return "task_cleanup_approved:" + strconv.FormatInt(taskID, 10)
}

// SetTaskCleanupApproved grants/revokes the next cleanup intent of a task. The
// approval is consumed atomically by ConsumeTaskCleanupApproved (six-phase flow:
// cleanup intents require explicit human/main-agent approval).
func (d *DB) SetTaskCleanupApproved(taskID int64, approved bool) error {
	if taskID <= 0 {
		return nil
	}
	return d.SetSetting(taskCleanupApprovalKey(taskID), strconv.FormatBool(approved))
}

// ConsumeTaskCleanupApproved reads and deletes the task's approval in one
// transaction, so two concurrent cleanup intents cannot both pass the gate.
func (d *DB) ConsumeTaskCleanupApproved(taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	key := taskCleanupApprovalKey(taskID)
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var value string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return value == "true" || value == "1", nil
}
