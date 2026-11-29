package service

import (
	mtwebsvc "github.com/ImSoheilPx/pxpanel/internal/vpn/mtprotoweb"

	"github.com/ImSoheilPx/pxpanel/internal/logger"
)

// Inbound-service glue for the mtproto-web plane — the inbound_mtproto.go
// twin for the third mtproto protocol string.
//
// mtproto-web is CLIENTLESS (one bridge profile per inbound, no per-user
// auth), so unlike mtproto/mtproto-c there is no per-client apply to push
// after a client edit: the client-plane switch in client_bulk.go and
// client_inbound_apply.go has no case to add for this protocol, and the
// client controller's reconcile fan-out finds no clients to touch. The
// inbound-level paths are covered by the runtime lifecycle cases
// (internal/web/runtime/local.go: AddInbound/DelInbound/UpdateInbound call
// the relay's listener reconcile directly) and by the vpn hooks
// (onMtprotoWebChanged), so this file only hosts the named extension point
// the other planes expose — a per-inbound immediate apply — for the parent
// wave to wire if the FE ever grows a client-shaped surface here.
//
// Traffic accounting: deliberately NOT collected for v1 (no per-user auth
// exists to bill; the relay is a pure splicer in front of the mtproto
// sidecar, which keeps its own accounting).
func (s *InboundService) applyLocalMtprotoWeb(inboundId int) {
	var mtprotoWebSvc mtwebsvc.MtprotoWebService
	inbound, err := s.GetInbound(inboundId)
	if err != nil || inbound == nil || inbound.Protocol != mtwebsvc.ProtoName {
		return
	}
	if !inbound.Enable {
		// Disabled: the reconcile stops the listener (it is not in the
		// desired set).
		if err := mtprotoWebSvc.RestartServices(); err != nil {
			logger.Debug("mtproto-web: reconcile after disable failed for inbound", inboundId, ":", err)
		}
		return
	}
	if err := mtprotoWebSvc.RestartServices(); err != nil {
		logger.Debug("mtproto-web: immediate reconcile failed for inbound", inboundId, ":", err)
	}
}
