package controller

// Core Settings control surface, ported from vpn-ui web/controller/core.go onto
// internal/vpn/coresettings + internal/vpn/coreconfig. Routes under
// /panel/api/core.

import (
	"strings"

	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/coreconfig"
	"github.com/ImSoheilPx/pxpanel/internal/vpn/coresettings"

	"github.com/gin-gonic/gin"
)

// VpnCoreController exposes status and control for the backend "cores"
// (Xray, L2TP/IPsec, PPTP, OpenVPN, RADIUS, …) shown in the Core Settings panel.
type VpnCoreController struct {
	BaseController

	coreService coresettings.CoreService
}

// NewVpnCoreController creates a new CoreController and initializes its routes.
func NewVpnCoreController(g *gin.RouterGroup) *VpnCoreController {
	a := &VpnCoreController{}
	a.initRouter(g)
	return a
}

// initRouter sets up the routes for core status and control under /panel/api/core.
func (a *VpnCoreController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/core")
	g.Use(requirePermVpn(model.PermCoreSettings))
	g.GET("/status", a.status)
	g.GET("/catalog", a.catalog)
	g.POST("/provision", a.provision)
	g.GET("/provision-status", a.provisionStatus)
	// Removing a core deletes its files and stops its daemon: escalation-class,
	// like the host reboot below.
	g.POST("/uninstall", requireSuperAdminVpn(), a.uninstallCores)
	g.GET("/uninstall-status", a.uninstallStatus)
	// Reboots the HOST: escalation-class.
	g.POST("/reboot", requireSuperAdminVpn(), a.reboot)
	g.POST("/restart/:core", a.restart)
	g.POST("/restart-all", a.restartAll)
	g.POST("/stop/:core", a.stop)
	g.GET("/logs/:core", a.logs)
	g.GET("/config/:core", a.coreConfig)
	// Editing a generated config is escalation-class in the same way uninstall and
	// reboot above are, and for a sharper reason than either: an OpenVPN or accel-ppp
	// config can name a script for a root daemon to execute, so write access here is
	// equivalent to running arbitrary code as root on the host. Reading stays on the
	// Core Settings bit, since the same operator can already read the same text
	// through the logs endpoint.
	g.POST("/config/:core", requireSuperAdminVpn(), a.saveCoreConfig)
}

// status returns the status of all cores plus the host/kernel system status and
// whether the VPN backend has been provisioned (setup completed).
func (a *VpnCoreController) status(c *gin.Context) {
	prov := coresettings.ProvisionState()
	jsonObj(c, gin.H{
		"cores":            a.coreService.GetCoresStatus(),
		"system":           a.coreService.GetSystemStatus(),
		"provisioned":      a.coreService.IsProvisioned(),
		"missingProtocols": a.coreService.MissingProtocols(),
		"rebootRequired":   prov.RebootRequired,
		"rebootModules":    prov.RebootModules,
		"rebootPkg":        prov.RebootPkg,
	}, nil)
}

// catalog lists every core with its install state, for the setup / add-core /
// uninstall-core dialogs.
func (a *VpnCoreController) catalog(c *gin.Context) {
	jsonObj(c, gin.H{
		"cores":       a.coreService.CoreCatalog(),
		"provisioned": a.coreService.IsProvisioned(),
	}, nil)
}

// selectedCores reads the `cores` form field, a comma-separated list of core
// names. Absent or empty means "every installable core", which is what the
// legacy all-in-one setup button sent and what the CLI still wants.
func selectedCores(c *gin.Context) []string {
	raw := c.PostForm("cores")
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// provision starts host/kernel provisioning (kernel modules + sysctl + daemon
// extraction) for the selected cores in the background and returns the initial
// run state. The client then polls provisionStatus for the live per-step
// progress. If a run is already in progress, this does not start a second one.
func (a *VpnCoreController) provision(c *gin.Context) {
	started := a.coreService.StartProvision(selectedCores(c))
	st := coresettings.ProvisionState()
	jsonObj(c, gin.H{
		"started":        started,
		"running":        st.Running,
		"done":           st.Done,
		"steps":          st.Steps,
		"rebootRequired": st.RebootRequired,
		"rebootModules":  st.RebootModules,
		"rebootPkg":      st.RebootPkg,
	}, nil)
}

// provisionStatus returns the live progress of the current/most-recent
// provisioning run: the steps emitted so far, whether it is still running or
// done, and the resulting provisioned flag.
func (a *VpnCoreController) provisionStatus(c *gin.Context) {
	st := coresettings.ProvisionState()
	jsonObj(c, gin.H{
		"running":        st.Running,
		"done":           st.Done,
		"steps":          st.Steps,
		"rebootRequired": st.RebootRequired,
		"rebootModules":  st.RebootModules,
		"rebootPkg":      st.RebootPkg,
		"provisioned":    a.coreService.IsProvisioned(),
	}, nil)
}

// uninstallCores removes the selected cores in the background. It refuses up
// front (with the reason) when a core is not installed or still has inbounds,
// so the dialog never opens a console on a run that was never going to start.
func (a *VpnCoreController) uninstallCores(c *gin.Context) {
	cores := selectedCores(c)
	// `inbounds` carries the operator's answer to "these cores still serve
	// inbounds": "delete" removes them with the core, "keep" strands them on
	// purpose. Absent means the question was never asked, and the service still
	// refuses — so an old client cannot strand inbounds by omission.
	started, err := a.coreService.StartCoreUninstall(cores, c.PostForm("inbounds"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.core.toasts.uninstalled"), err)
		return
	}
	st := a.coreService.CoreUninstallStatus()
	jsonObj(c, gin.H{
		"started": started,
		"running": st.Running,
		"done":    st.Done,
		"steps":   st.Steps,
		"kept":    st.Kept,
		"cores":   st.Cores,
	}, nil)
}

// uninstallStatus returns the live progress of the current/most-recent core
// uninstall, in the same shape as provisionStatus so one console renders both.
func (a *VpnCoreController) uninstallStatus(c *gin.Context) {
	st := a.coreService.CoreUninstallStatus()
	jsonObj(c, gin.H{
		"running": st.Running,
		"done":    st.Done,
		"steps":   st.Steps,
		"kept":    st.Kept,
		"cores":   st.Cores,
	}, nil)
}

// reboot restarts the host machine. It is offered after provisioning installs a
// kernel-modules package whose modules only load into a freshly booted kernel
// (L2TP/PPTP on minimal cloud images). The response is sent before the machine
// goes down, so the client can show a "rebooting" state.
func (a *VpnCoreController) reboot(c *gin.Context) {
	err := a.coreService.Reboot()
	jsonMsg(c, I18nWeb(c, "pages.core.toasts.rebooting"), err)
}

// restart restarts the daemon(s) for the given core.
func (a *VpnCoreController) restart(c *gin.Context) {
	err := a.coreService.RestartCore(c.Param("core"))
	jsonMsg(c, I18nWeb(c, "pages.core.toasts.restarted"), err)
}

// restartAll restarts every core.
func (a *VpnCoreController) restartAll(c *gin.Context) {
	err := a.coreService.RestartAll()
	jsonMsg(c, I18nWeb(c, "pages.core.toasts.restarted"), err)
}

// stop stops the given core, where supported (xray, l2tp, pptp, openvpn, radius).
func (a *VpnCoreController) stop(c *gin.Context) {
	err := a.coreService.StopCore(c.Param("core"))
	jsonMsg(c, I18nWeb(c, "pages.core.toasts.stopped"), err)
}

// logs returns the recent captured output for a core's process(es).
func (a *VpnCoreController) logs(c *gin.Context) {
	jsonObj(c, a.coreService.CoreLogs(c.Param("core")), nil)
}

// coreConfig lists the config files a core writes, each with the text as it stands
// right now (the generated body with any operator override merged in) and the
// override itself.
//
// An empty list is a real answer rather than a failure: wg-c, AmneziaWG and the GRE
// tunnel are programmed through kernel netlink, SSH and RADIUS run inside the
// panel, and a core with no inbound has nothing to generate a config for yet.
func (a *VpnCoreController) coreConfig(c *gin.Context) {
	core := c.Param("core")
	jsonObj(c, gin.H{
		"core":    core,
		"targets": coreconfig.TargetsFor(core),
	}, nil)
}

// coreConfigForm is one save. The file is addressed by inbound + file NAME, never
// by path: the service matches both against a catalog it builds itself, so this
// endpoint cannot be steered into writing somewhere it does not already write.
//
// Bound with `form:` tags because every POST from this panel is form-urlencoded
// (axios runs bodies through Qs.stringify), not JSON.
type coreConfigForm struct {
	InboundId int    `form:"inboundId"`
	File      string `form:"file"`
	Mode      string `form:"mode"`
	Text      string `form:"text"`
}

// applyAndWatch closes the "a config the core cannot bind never replaces a
// working one" contract for the daemon config editor: the edit is stored, the
// core restarted, and the core is then watched for the config window. A core
// that reports running keeps the edit; one that never comes up (or whose
// restart failed outright) gets the override rolled back and restarted once
// more, restoring the last-known-good file. The response says which happened,
// so the UI never tells the operator their text was kept when it was reverted.
func (a *VpnCoreController) applyAndWatch(core string, inboundId int, file string, restartErr error) coreconfig.CoreConfigHealth {
	health := coreconfig.CoreConfigHealth{Logs: a.coreService.CoreLogs(core)}

	healthy := func() bool {
		for _, cs := range a.coreService.GetCoresStatus() {
			if cs.Name == core {
				return cs.State == coresettings.CoreRunning
			}
		}
		return false
	}

	if restartErr == nil {
		health.OK = coreconfig.WatchApply(
			healthy,
			coreconfig.CoreConfigWatchWindow,
			coreconfig.CoreConfigWatchSettle,
			coreconfig.CoreConfigWatchTick,
		)
	}
	if health.OK {
		return health
	}

	// The core did not come up with the new file: roll the override back and
	// restart once more. A successful rollback restores the last-known-good
	// file, so the daemon is healthy again — OK reflects that (the FE keys its
	// message off Reverted, not OK), while a failed rollback restart leaves the
	// daemon down and reports not-ok with both attempts in the logs.
	if err := coreconfig.RemoveOverride(core, inboundId, file); err != nil {
		health.Logs += "\n" + "rollback failed: " + err.Error()
		health.Reverted = false
		health.OK = false
		return health
	}
	if err := a.coreService.RestartCore(core); err != nil {
		health.Logs += "\n" + "rollback restart failed: " + err.Error()
		health.Reverted = false
		health.OK = false
		return health
	}
	health.Reverted = true
	health.OK = true
	health.Logs = a.coreService.CoreLogs(core)
	return health
}

// saveCoreConfig stores an override for one of a core's config files, restarts
// the core so it lands on disk, and reports the outcome.
//
// PORT NOTE: vpn-ui's SaveCoreConfigOverride also watched the core's processes for
// CoreConfigWatchWindow and auto-reverted the override when it would not come back.
// The watch landed in coreconfig as exported windows (CoreConfigWatch*) but the
// per-core watcher itself did not; until it does, the override is stored and the
// core restarted, and the response carries the core's fresh status and captured
// logs so a failed edit is at least visible in the same call. The windows are kept
// imported so the swap-in reuses exactly these constants.
func (a *VpnCoreController) saveCoreConfig(c *gin.Context) {
	var form coreConfigForm
	if err := c.ShouldBind(&form); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.core.toasts.configSaved"), err)
		return
	}
	// The panel's own editor always names the mode, and always says `replace`: it
	// shows the whole file. A caller that omits it is an API caller, and gets the
	// conservative one, which leaves the generator's output in place.
	if form.Mode == "" {
		form.Mode = coreconfig.ModeAppend
	}
	core := c.Param("core")
	err := coreconfig.StoreOverride(core, form.InboundId, form.File, form.Mode, form.Text)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.core.toasts.configSaved"), err)
		return
	}
	_ = coreconfig.CoreConfigWatchWindow
	restartErr := a.coreService.RestartCore(core)
	health := a.applyAndWatch(core, form.InboundId, form.File, restartErr)
	jsonMsgObj(c, I18nWeb(c, "pages.core.toasts.configSaved"), gin.H{
		"health": health,
		// The refreshed list, so the editor re-renders against what the generator
		// actually produced rather than against what it had before the save.
		"targets": coreconfig.TargetsFor(core),
	}, nil)
}
