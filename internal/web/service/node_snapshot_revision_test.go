package service

import (
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
)

// The snapshot revision is the seam the traffic poll will use to skip a full
// merge: it must advance once per successful push, hold still on a failed one,
// and reset whenever the node row changes (#7014).
func TestNodeSnapshotRevisionBumpsPerPushAndResetsOnChange(t *testing.T) {
	setupConflictDB(t)
	svc := &NodeService{}
	resetNodeSnapshotRevision(0)
	t.Cleanup(func() { resetNodeSnapshotRevision(1) })

	if got := svc.NodeSnapshotRevision(1); got != 0 {
		t.Fatalf("initial revision = %d, want 0", got)
	}

	svc.BumpNodeSnapshotRevision(1)
	first := svc.NodeSnapshotRevision(1)
	if first != 1 {
		t.Fatalf("revision after first push = %d, want 1", first)
	}
	svc.BumpNodeSnapshotRevision(1)
	if svc.NodeSnapshotRevision(1) != first+1 {
		t.Fatalf("revision must increase monotonically per push")
	}
	// Another node counts independently.
	svc.BumpNodeSnapshotRevision(2)
	t.Cleanup(func() { resetNodeSnapshotRevision(2) })
	if svc.NodeSnapshotRevision(2) != 1 || svc.NodeSnapshotRevision(1) != first+1 {
		t.Fatalf("revisions must be tracked per node")
	}
	// Non-ids are inert.
	svc.BumpNodeSnapshotRevision(0)
	if svc.NodeSnapshotRevision(0) != 0 {
		t.Fatalf("revision for node 0 must stay 0")
	}

	node := &model.Node{Id: 1, Name: "rev-n1", Address: "127.0.0.1", Port: 2096, ApiToken: "tok", Enable: true}
	if err := database.GetDB().Create(node).Error; err != nil {
		t.Fatal(err)
	}
	if err := svc.Update(node.Id, node); err != nil {
		t.Fatalf("update node: %v", err)
	}
	if got := svc.NodeSnapshotRevision(node.Id); got != 0 {
		t.Fatalf("revision after a node edit = %d, want reset to 0", got)
	}
}
