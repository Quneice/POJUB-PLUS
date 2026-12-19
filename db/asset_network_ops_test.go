package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestNetworkModelSegmentsPivotsAccessPaths(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("net-model-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	n := as.Network()
	cidr := fmt.Sprintf("10.%d.%d.0/24", (stamp/100)%200+1, stamp%200+1)
	segID, err := n.UpsertSegment(SegmentReq{
		CIDR: cidr, Label: "DMZ", Layer: "internal", SourceTaskID: task.ID, Source: "agent", Evidence: "nmap",
	})
	if err != nil {
		t.Fatalf("upsert segment: %v", err)
	}
	segID2, err := n.UpsertSegment(SegmentReq{CIDR: cidr, Label: "更新后", SourceTaskID: task.ID})
	if err != nil || segID2 != segID {
		t.Fatalf("segment upsert not idempotent: id=%d/%d err=%v", segID, segID2, err)
	}
	seg, err := n.GetSegment(segID)
	if err != nil || seg == nil || seg.Label != "更新后" {
		t.Fatalf("get segment: %+v err=%v", seg, err)
	}
	if _, err := n.UpsertSegment(SegmentReq{CIDR: "not-a-cidr"}); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
	if _, err := n.UpsertSegment(SegmentReq{CIDR: cidr, Layer: "dmz"}); err == nil {
		t.Fatal("expected invalid layer error")
	}

	// Create an IP asset in the segment and a pivot targeting it.
	ip := fmt.Sprintf("10.%d.%d.%d", (stamp/100)%200+1, stamp%200+1, (stamp%50)+10)
	assetID, err := as.CreateManualAsset(ManualAssetInput{Type: "ip", IP: ip})
	if err != nil {
		t.Fatalf("create asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = $1`, assetID) })

	pivotID, err := n.CreatePivot(PivotReq{
		TaskID: task.ID, EntryAssetID: &assetID, Kind: "socks5",
		ProxyURL: "socks5://127.0.0.1:1080", TargetCIDR: cidr, TargetSegmentID: &segID, OwnerPhase: "lateral",
	})
	if err != nil {
		t.Fatalf("create pivot: %v", err)
	}
	pivots, err := n.ListPivots(task.ID, "")
	if err != nil || len(pivots) != 1 || pivots[0].ID != pivotID {
		t.Fatalf("list pivots: %+v err=%v", pivots, err)
	}
	if pivots[0].ListenPort != nil {
		t.Fatalf("unexpected listen port: %v", *pivots[0].ListenPort)
	}

	if err := n.SetAssetNetwork(assetID, &segID, &pivotID); err != nil {
		t.Fatalf("set asset network: %v", err)
	}
	got, err := as.GetByIDs([]int64{assetID})
	if err != nil || len(got) != 1 {
		t.Fatalf("get asset: %v len=%d", err, len(got))
	}
	a := got[0]
	if a.SegmentID == nil || *a.SegmentID != segID || a.ViaPivotID == nil || *a.ViaPivotID != pivotID {
		t.Fatalf("network columns not set: %+v", a)
	}
	if a.NetworkPosition != "internal" {
		t.Fatalf("network_position=%q want internal", a.NetworkPosition)
	}
	if a.SegmentLabel != "更新后" {
		t.Fatalf("segment label=%q", a.SegmentLabel)
	}

	// Paths: idempotent even with NULL pivot_id (expression unique index).
	pathID, err := n.AddPath(PathReq{TaskID: task.ID, SrcKind: "asset", SrcID: assetID, DstKind: "segment", DstID: segID, Rel: "reaches"})
	if err != nil {
		t.Fatalf("add path: %v", err)
	}
	pathID2, err := n.AddPath(PathReq{TaskID: task.ID, SrcKind: "asset", SrcID: assetID, DstKind: "segment", DstID: segID, Rel: "reaches", Evidence: "e"})
	if err != nil || pathID2 != pathID {
		t.Fatalf("path upsert not idempotent: %d/%d err=%v", pathID, pathID2, err)
	}
	paths, err := n.ListPaths(task.ID)
	if err != nil || len(paths) != 1 {
		t.Fatalf("list paths: %+v err=%v", paths, err)
	}

	// Host access upsert keyed by (task, asset, kind, credential_ref).
	haID, err := n.UpsertHostAccess(HostAccessReq{TaskID: task.ID, AssetID: assetID, Kind: "shell", Privilege: "user", Username: "root", PivotID: &pivotID})
	if err != nil {
		t.Fatalf("upsert host access: %v", err)
	}
	haID2, err := n.UpsertHostAccess(HostAccessReq{TaskID: task.ID, AssetID: assetID, Kind: "shell", Privilege: "admin", Username: "root"})
	if err != nil || haID2 != haID {
		t.Fatalf("host access upsert not idempotent: %d/%d err=%v", haID, haID2, err)
	}
	accesses, err := n.ListHostAccess(task.ID, assetID, "active")
	if err != nil || len(accesses) != 1 || accesses[0].Privilege != "admin" {
		t.Fatalf("list host access: %+v err=%v", accesses, err)
	}
	if ok, err := n.ActiveAccessExists(task.ID, []int64{assetID}); err != nil || !ok {
		t.Fatalf("active access exists: %v %v", ok, err)
	}

	if err := n.ClosePivot(task.ID, pivotID, "cleanup"); err != nil {
		t.Fatalf("close pivot: %v", err)
	}
	if ok, err := n.ActivePivotExists(task.ID); err != nil || ok {
		t.Fatalf("active pivot should be false: %v %v", ok, err)
	}
	if err := n.SetAssetNetworkPosition(assetID, "external"); err != nil {
		t.Fatalf("set position: %v", err)
	}
	if err := n.SetAssetNetworkPosition(assetID, "bogus"); err == nil {
		t.Fatal("expected invalid position error")
	}
}

func TestAssetOpsAccessPathsCredentialsPrivilegesFootholds(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	stamp := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("asset-ops-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	var createdCredIDs []int64
	defer func() {
		for _, id := range createdCredIDs {
			_, _ = d.Exec(`DELETE FROM asset_credentials WHERE id = $1`, id)
		}
	}()

	// Access path + status event.
	name := fmt.Sprintf("web-shell-%d", stamp)
	pathID, err := as.UpsertAssetAccessPath(AssetAccessPathInput{
		TaskID: task.ID, Name: name, PathType: "web_shell", Direction: "external_to_internal",
		Status: "available", Availability: "available", Notes: "first",
	})
	if err != nil {
		t.Fatalf("upsert access path: %v", err)
	}
	pathID2, err := as.UpsertAssetAccessPath(AssetAccessPathInput{TaskID: task.ID, Name: name, PathType: "web_shell", Direction: "external_to_internal"})
	if err != nil || pathID2 != pathID {
		t.Fatalf("access path not idempotent: %d/%d err=%v", pathID, pathID2, err)
	}
	if err := as.UpdateAssetAccessPathStatus(task.ID, pathID, "failed", "unavailable", "connection refused", "agent"); err != nil {
		t.Fatalf("update access path status: %v", err)
	}
	if err := as.UpdateAssetAccessPathStatus(task.ID+1, pathID, "available", "available", "", "agent"); err == nil {
		t.Fatal("expected task ownership error")
	}
	events, err := as.ListAssetOpsRows("access_path_events", AssetOpsFilter{AccessPathID: pathID})
	if err != nil || len(events) != 1 || events[0]["event_type"] != "status_changed" {
		t.Fatalf("access path events: %+v err=%v", events, err)
	}
	paths, err := as.ListAssetOpsRows("access_paths", AssetOpsFilter{TaskID: task.ID, Status: "failed"})
	if err != nil || len(paths) != 1 {
		t.Fatalf("list access paths: %+v err=%v", paths, err)
	}

	// Privilege upsert + list.
	privID, err := as.UpsertAssetPrivilege(AssetPrivilegeInput{TaskID: task.ID, Account: "root", PrivilegeLevel: "admin", AccessMethod: "ssh"})
	if err != nil {
		t.Fatalf("upsert privilege: %v", err)
	}
	privID2, err := as.UpsertAssetPrivilege(AssetPrivilegeInput{TaskID: task.ID, Account: "root", PrivilegeLevel: "admin", Status: "expired"})
	if err != nil || privID2 != privID {
		t.Fatalf("privilege upsert not idempotent: %d/%d err=%v", privID, privID2, err)
	}
	privs, err := as.ListAssetOpsRows("privileges", AssetOpsFilter{TaskID: task.ID})
	if err != nil || len(privs) != 1 || privs[0]["status"] != "expired" {
		t.Fatalf("list privileges: %+v err=%v", privs, err)
	}

	// Foothold upsert + list.
	fhID, err := as.UpsertAssetFoothold(AssetFootholdInput{TaskID: task.ID, Mechanism: "cron", Name: "beacon", Location: "/etc/cron.d/x"})
	if err != nil {
		t.Fatalf("upsert foothold: %v", err)
	}
	fhID2, err := as.UpsertAssetFoothold(AssetFootholdInput{TaskID: task.ID, Mechanism: "cron", Name: "beacon", Location: "/etc/cron.d/x", Status: "removed", RemovedAt: time.Now().UTC().Format(time.RFC3339)})
	if err != nil || fhID2 != fhID {
		t.Fatalf("foothold upsert not idempotent: %d/%d err=%v", fhID, fhID2, err)
	}
	footholds, err := as.ListAssetOpsRows("footholds", AssetOpsFilter{TaskID: task.ID})
	if err != nil || len(footholds) != 1 || footholds[0]["status"] != "removed" {
		t.Fatalf("list footholds: %+v err=%v", footholds, err)
	}

	// Attack step.
	stepID, err := as.RecordAssetAttackStep(AssetAttackStepInput{TaskID: task.ID, StepType: "lateral_move", Title: "从跳板进入内网", Description: "ssh 10.0.0.5", OccurredAt: time.Now().UTC().Format(time.RFC3339)})
	if err != nil || stepID == 0 {
		t.Fatalf("record attack step: %d err=%v", stepID, err)
	}
	if _, err := as.RecordAssetAttackStep(AssetAttackStepInput{TaskID: task.ID, StepType: "bogus", Title: "x"}); err == nil {
		t.Fatal("expected invalid step_type error")
	}
	steps, err := as.ListAssetOpsRows("attack_steps", AssetOpsFilter{TaskID: task.ID})
	if err != nil || len(steps) != 1 || steps[0]["title"] != "从跳板进入内网" {
		t.Fatalf("list attack steps: %+v err=%v", steps, err)
	}

	// Intel + credential promotion.
	intelID, credID, err := as.RecordAssetIntelItemWithCredential(AssetIntelItemInput{
		TaskID: task.ID, IntelType: "credential", Title: "发现 SSH 口令", Value: fmt.Sprintf("S3cret-%d", stamp),
		Attributes: fmt.Sprintf(`{"account":"root","domain":"10.0.0.5","credential_type":"password","cooldown_seconds":600}`),
		Source:     "agent",
	})
	if err != nil || intelID == 0 || credID == 0 {
		t.Fatalf("record intel credential: intel=%d cred=%d err=%v", intelID, credID, err)
	}
	createdCredIDs = append(createdCredIDs, credID)
	creds, err := as.ListAssetOpsRows("credentials", AssetOpsFilter{})
	if err != nil {
		t.Fatalf("list credentials: %v", err)
	}
	foundCred := false
	for _, c := range creds {
		if c["account"] == "root" && c["credential_type"] == "password" {
			foundCred = true
		}
	}
	if !foundCred {
		t.Fatalf("credential not listed: %+v", creds)
	}
	// Intel dedup: same value returns the same credential and one intel row.
	_, credID2, err := as.RecordAssetIntelItemWithCredential(AssetIntelItemInput{
		TaskID: task.ID, IntelType: "credential", Title: "发现 SSH 口令", Value: fmt.Sprintf("S3cret-%d", stamp),
		Attributes: `{"account":"root","domain":"10.0.0.5","credential_type":"password"}`, Source: "agent",
	})
	if err != nil || credID2 != credID {
		t.Fatalf("credential dedup failed: %d vs %d err=%v", credID, credID2, err)
	}
	intel, err := as.ListAssetOpsRows("intel_items", AssetOpsFilter{TaskID: task.ID, IntelType: "credential", Query: "SSH"})
	if err != nil || len(intel) != 1 {
		t.Fatalf("list intel: %+v err=%v", intel, err)
	}

	// Credential usage + cooldown guard.
	if err := as.RecordAssetCredentialUsageStatus(AssetCredentialUsageInput{TaskID: task.ID, CredentialID: credID, Result: "locked"}); err != nil {
		t.Fatalf("record locked usage: %v", err)
	}
	err = as.RecordAssetCredentialUsageStatus(AssetCredentialUsageInput{TaskID: task.ID, CredentialID: credID, Result: "success"})
	var cool *CredentialCooldownError
	if !errors.As(err, &cool) {
		t.Fatalf("expected cooldown error, got %v", err)
	}
	if err := as.RecordAssetCredentialUsageStatus(AssetCredentialUsageInput{TaskID: task.ID, CredentialID: credID, Result: "bogus"}); err == nil {
		t.Fatal("expected invalid result error")
	}
}
