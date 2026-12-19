package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

// Planner/agent must not self-authorize the platform host / Docker networks as
// test scope when the operator never mentioned them in the task description/goal.
func TestAddTaskScopeRejectsUngroundedLocalNetwork(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("测试 example.com 站点", "对 example.com 做渗透测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	as.SetScopeAutoApprove(func() string { return db.ScopeAutoApproveAll })

	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(as, d.Companies())

	res, err := ts.addTaskScope().Call(t.Context(),
		json.RawMessage(`{"kind":"cidr","value":"172.28.10.0/24","reason":"docker network inspect ctf-lab"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "未出现在任务目标或描述中") {
		t.Fatalf("local docker CIDR should be rejected: %s", res.Flatten())
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Net == "172.28.10.0/24" {
			t.Fatalf("ungrounded local network was added to task scope: %+v", r)
		}
	}

	// An operator-specified private range in the task text is allowed.
	task2, err := d.CreateTask("内网授权 192.168.1.0/24", "对 192.168.1.0/24 网段做渗透测试", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task2.ID) })
	ts2 := NewToolSet(d.Exploration(task2.ExplorationID), "planner")
	ts2.SetTaskID(task2.ID)
	ts2.SetAssetStore(as, d.Companies())
	res, err = ts2.addTaskScope().Call(t.Context(),
		json.RawMessage(`{"kind":"cidr","value":"192.168.1.0/24","reason":"task description explicitly authorizes this subnet"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("grounded private CIDR should be allowed: %v %s", err, res.Flatten())
	}
	if strings.Contains(res.Flatten(), "未出现在任务目标或描述中") {
		t.Fatalf("grounded private CIDR rejected: %s", res.Flatten())
	}
}

func TestPlannerSystemHasTargetGuard(t *testing.T) {
	sys := plannerSystem("对 example.com 做渗透", "data", "work")
	for _, want := range []string{"目标边界（代码强制", "127.0.0.1", "127.0.0.1、localhost", "add_task_scope"} {
		if !strings.Contains(sys, want) {
			t.Fatalf("planner system prompt missing target guard phrase %q", want)
		}
	}
}
