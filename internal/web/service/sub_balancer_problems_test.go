package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
)

// The JSON-incapable list is the API contract behind the balancer's
// json_incapable_protocol advisories: it must name exactly the protocols the
// renderer's Protocol switch skips. The switch lives in internal/sub — this
// reads the source, so the two cannot drift silently.
func TestSubBalancerJSONIncapableProtocolsMatchRenderer(t *testing.T) {
	// Resolve the renderer source relative to this test file: a CWD-relative
	// path breaks wherever the suite is invoked from another directory.
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("renderer source unavailable: no caller frame")
	}
	source, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "..", "sub", "json_service.go"))
	if err != nil {
		t.Skipf("renderer source unavailable: %v", err)
	}
	for _, line := range strings.Split(string(source), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "case \"") || !strings.Contains(trimmed, ":") {
			continue
		}
		names := strings.Split(strings.TrimPrefix(trimmed, "case "), ",")
		for _, name := range names {
			proto := strings.Trim(strings.TrimSpace(name), `":`)
			if proto == "" || strings.Contains(name, ":") {
				continue
			}
			switch proto {
			case "amneziawg", "tuic":
				if _, bad := jsonIncapableProtocols[proto]; !bad {
					t.Errorf("renderer skips %q but the incapable list does not name it", proto)
				}
			default:
				if _, bad := jsonIncapableProtocols[proto]; bad {
					t.Errorf("renderer emits %q but the incapable list names it", proto)
				}
			}
		}
	}
	if len(jsonIncapableProtocols) != 2 {
		t.Errorf("jsonIncapableProtocols = %d entries, want exactly amneziawg and tuic", len(jsonIncapableProtocols))
	}
}

func TestDiagnoseSubBalancerReportsEveryCauseByCode(t *testing.T) {
	setupConflictDB(t)
	db := database.GetDB()

	enabledIB := &model.Inbound{Tag: "diag-ok", Enable: true, Port: 45601, Protocol: model.VLESS, Settings: `{"clients":[]}`}
	disabledIB := &model.Inbound{Tag: "diag-off", Enable: false, Port: 45602, Protocol: model.VLESS, Settings: `{"clients":[]}`}
	incapableIB := &model.Inbound{Tag: "diag-awg", Enable: true, Port: 45603, Protocol: model.AmneziaWG, Settings: `{"clients":[]}`}
	for _, ib := range []*model.Inbound{enabledIB, disabledIB, incapableIB} {
		if err := db.Create(ib).Error; err != nil {
			t.Fatal(err)
		}
	}
	// The enabled inbound has a client, but its only enabled host excludes JSON.
	if err := db.Create(&model.ClientInbound{ClientId: 901, InboundId: enabledIB.Id}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Host{InboundId: enabledIB.Id, Remark: "closed", ExcludeFromSubTypes: []string{"json"}}).Error; err != nil {
		t.Fatal(err)
	}

	b := &model.SubBalancer{Remark: "diag", Strategy: "random", Enabled: true, InboundIds: []int{
		enabledIB.Id, disabledIB.Id, incapableIB.Id, 987654,
	}}
	problems := diagnoseSubBalancer(b, map[int]*model.Inbound{
		enabledIB.Id:   enabledIB,
		disabledIB.Id:  disabledIB,
		incapableIB.Id: incapableIB,
	}, map[int]int{enabledIB.Id: 1}, map[int]bool{enabledIB.Id: true})

	codes := make([]string, 0, len(problems))
	for _, p := range problems {
		codes = append(codes, p.Code)
	}
	for _, want := range []string{
		SubBalancerProblemUnknownInbound,
		SubBalancerProblemDisabledInbound,
		SubBalancerProblemJSONIncapable,
		SubBalancerProblemHostsExcluded,
		SubBalancerProblemNoMembers,
	} {
		found := false
		for _, code := range codes {
			if code == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("problems %v miss code %q", problems, want)
		}
	}
	if len(problems) != 5 {
		t.Errorf("problems = %d entries, want 5 (no inbound_without_clients: the host close hides the client count)", len(problems))
	}

	// A healthy balancer reports nothing, and the log fingerprint clears.
	healthy := diagnoseSubBalancer(&model.SubBalancer{InboundIds: []int{enabledIB.Id}},
		map[int]*model.Inbound{enabledIB.Id: enabledIB}, map[int]int{enabledIB.Id: 1}, map[int]bool{})
	if len(healthy) != 0 {
		t.Errorf("healthy balancer reported %v", healthy)
	}
	if got := problemsFingerprint(nil); got != "" {
		t.Errorf("fingerprint of no problems = %q, want empty", got)
	}
}

// The diagnosis reads only its own columns: a balancer listing an inbound whose
// row is gone must never crash the listing (#7209).
func TestLoadBalancerMemberInboundsToleratesUnknownIDs(t *testing.T) {
	setupConflictDB(t)
	byID, clients, hostsClosed, err := loadBalancerMemberInbounds([]int{993001})
	if err != nil {
		t.Fatalf("loadBalancerMemberInbounds: %v", err)
	}
	if len(byID) != 0 || len(clients) != 0 || len(hostsClosed) != 0 {
		t.Fatalf("unknown id produced state: %+v %+v %+v", byID, clients, hostsClosed)
	}
	problems := diagnoseSubBalancer(&model.SubBalancer{InboundIds: []int{993001}}, byID, clients, hostsClosed)
	if len(problems) != 1 || problems[0].Code != SubBalancerProblemUnknownInbound {
		t.Fatalf("problems = %v, want exactly unknown_inbound", problems)
	}
}
