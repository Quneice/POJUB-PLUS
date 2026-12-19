package server

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

func TestTaskTextHasTarget(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"empty", "", false},
		{"generic playbook prose", "以内网可达性为起点完成域渗透测试，产出攻击路径报告。流程：立足点→提权→凭据→横向→域专项→数据证明。", false},
		{"url", "测试 https://example.com 站点", true},
		{"bare domain", "对 sxxyxyy.com 做完整渗透测试", true},
		{"ip port", "目标 10.0.0.5:8080", true},
		{"cidr", "授权范围 192.168.1.0/24", true},
		{"uploaded file only", "分析上传的源码包\n\n【上传文件（绝对路径）】 worker 可用 Read/Bash 按路径打开：\n- C:/tmp/a.zip（1 KB）\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := taskTextHasTarget(tc.text); got != tc.want {
				t.Fatalf("taskTextHasTarget(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

// POST /api/tasks without any concrete target must be rejected before any task
// row, goal decomposition, or planner/worker is created — no local-network probing.
func TestCreateTaskRejectsMissingTarget(t *testing.T) {
	body := `{"description":"适用：已有外网立足点或域内可达性（VPN/办公网）。流程：立足点稳定化→本机提权→凭据收集→横向移动。","goal":"以内网可达性为起点完成域渗透测试，产出攻击路径报告。"}`
	rec := httptest.NewRecorder()
	(&Server{}).createTask(rec, httptest.NewRequest("POST", "/api/tasks", strings.NewReader(body)))
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "未指定测试目标") {
		t.Fatalf("error body should mention missing target, got %s", rec.Body.String())
	}
}

func TestTaskTargetSpecifiedFromScopeOrCompany(t *testing.T) {
	s, m := newPhaseTestServer(t)
	// Generic text without target → false.
	task, err := m.CreateTaskWithOptions("generic", "完成一次渗透测试", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if s.taskTargetSpecified(task) {
		t.Fatal("generic task with no target must not be considered specified")
	}
	if _, err := s.applyTaskControl(task, "resume"); err == nil || !strings.Contains(err.Error(), "未指定测试目标") {
		t.Fatalf("resume of target-less task must be refused, got %v", err)
	}
	// Operator/goals-approved task_scope row makes it specified.
	taskID := taskIDOf(task)
	if _, err := m.Assets().AddAgentScope(taskID, "root_domain", "scoped.example", "operator scope", "manual"); err != nil {
		t.Fatal(err)
	}
	if !s.taskTargetSpecified(task) {
		t.Fatal("task with approved task_scope should count as having a target")
	}
}
