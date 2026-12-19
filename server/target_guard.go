package server

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// uploadedFilesMarker is the manifest header the web UI appends to a task
// description when files are uploaded (see tasks/page.tsx appendUploads). A task
// whose only explicit test object is an uploaded artifact still has a target.
const uploadedFilesMarker = "【上传文件（绝对路径）】"

// taskTextHasTarget reports whether free text names a concrete test target:
// a URL, host/domain, or IPv4/IPv6 (parseTarget), or an uploaded-file manifest.
// Generic template / playbook prose with no address returns false.
func taskTextHasTarget(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	if _, _, _, ok := parseTarget(text); ok {
		return true
	}
	return strings.Contains(text, uploadedFilesMarker)
}

// taskTargetSpecified reports whether a task has an explicit testing target or
// authorized scope before any planner/worker is allowed to run:
//   - description/goal contains a concrete target (URL/domain/IP/CIDR) or an
//     uploaded-file manifest;
//   - the task already has an approved/coverage task_scope row (operator / goals);
//   - an associated company has an approved company_scope;
//   - a source task has a target or approved scope.
//
// Tasks created without any of these must not start probing (in particular the
// planner must not fall back to inspecting the local host / Docker networks).
func (s *Server) taskTargetSpecified(t *Task) bool {
	if t == nil {
		return false
	}
	if taskTextHasTarget(t.Description + "\n" + t.Goal) {
		return true
	}
	var pg *db.DB
	if s != nil && s.m != nil {
		pg = s.m.pg
	}
	if pg == nil {
		return false
	}
	if taskID, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64); err == nil && taskID > 0 {
		if scopeCount(pg, `SELECT count(*) FROM task_scope WHERE task_id=$1 AND state IN ('approved','coverage')`, taskID) > 0 {
			return true
		}
	}
	for _, cid := range t.CompanyIDs {
		if cid <= 0 {
			continue
		}
		if scopeCount(pg, `SELECT count(*) FROM company_scope WHERE company_id=$1 AND state='approved'`, cid) > 0 {
			return true
		}
	}
	for _, sid := range t.SourceTaskIDs {
		if sid <= 0 {
			continue
		}
		if scopeCount(pg, `SELECT count(*) FROM task_scope WHERE task_id=$1 AND state IN ('approved','coverage')`, sid) > 0 {
			return true
		}
		if src, ok := s.m.Task(strconv.FormatInt(sid, 10)); ok && src != nil {
			if taskTextHasTarget(src.Description + "\n" + src.Goal) {
				return true
			}
		}
	}
	return false
}

func scopeCount(pg *db.DB, query string, args ...any) int {
	if pg == nil {
		return 0
	}
	var n int
	if err := pg.QueryRow(query, args...).Scan(&n); err != nil {
		return 0
	}
	return n
}

// missingTargetMessage is the user-facing 400 error when a task is created with
// no concrete target/scope.
const missingTargetMessage = "未指定测试目标：请在「描述」或「目标」中写明测试目标 URL / 域名 / IP / 网段，或关联已有范围的企业/来源任务"

// targetGuardActivity is emitted when a legacy/restored task without a target
// reaches the engine gate. It explains why nothing was tested.
func missingTargetActivity() string {
	return fmt.Sprintf("⛔ %s；任务已暂停，未进行任何测试或本机网络探测。", missingTargetMessage)
}
