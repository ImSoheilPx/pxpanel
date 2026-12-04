// Package main is the entry point for the panel application.
// It initializes the database, web server, and handles command-line operations for managing the panel.
package main

import (
	"bufio"
	"context"
	crand "crypto/rand"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	_ "unsafe"

	"github.com/ImSoheilPx/pxpanel/internal/config"
	"github.com/ImSoheilPx/pxpanel/internal/crypto/nodetoken"
	"github.com/ImSoheilPx/pxpanel/internal/database"
	"github.com/ImSoheilPx/pxpanel/internal/database/model"
	"github.com/ImSoheilPx/pxpanel/internal/logger"
	"github.com/ImSoheilPx/pxpanel/internal/sub"
	"github.com/ImSoheilPx/pxpanel/internal/tunnelmonitor"
	"github.com/ImSoheilPx/pxpanel/internal/util/sys"
	"github.com/ImSoheilPx/pxpanel/internal/vpn"
	"github.com/ImSoheilPx/pxpanel/internal/web"
	"github.com/ImSoheilPx/pxpanel/internal/web/global"
	"github.com/ImSoheilPx/pxpanel/internal/web/service"
	"github.com/ImSoheilPx/pxpanel/internal/web/service/panel"
	"github.com/ImSoheilPx/pxpanel/internal/web/service/tgbot"

	"github.com/joho/godotenv"
	"github.com/op/go-logging"
)

// cliFallbackTokenName is the single token the CLI regenerates, so `-getApiToken`
// cannot accumulate admin-equivalent credentials that are never revoked.
const cliFallbackTokenName = "cli-fallback"

// installTokenName is minted once on a panel with no tokens and is deliberately
// not the rotated slot, so the credential the installer recorded keeps working.
const installTokenName = "install"

// initNodeTokenCrypto loads the process codec, preferring the key file over
// the environment and failing closed when an enabled policy lacks a key.
func initNodeTokenCrypto() error {
	mode, err := nodetoken.ParseMode(config.GetNodeTokenEncryptionMode())
	if err != nil {
		return err
	}
	if mode == nodetoken.ModeOff {
		c, _ := nodetoken.NewCodec(nodetoken.ModeOff, nil)
		nodetoken.Init(c)
		return nil
	}
	ring, ferr := (nodetoken.FileKeySource{Path: config.GetNodeTokenKeyFile()}).Load()
	if ferr != nil {
		var eerr error
		if ring, eerr = (nodetoken.EnvKeySource{Var: config.GetNodeTokenKeyEnv()}).Load(); eerr != nil {
			return fmt.Errorf("load node-token key: file: %w; env: %w", ferr, eerr)
		}
	}
	c, err := nodetoken.NewCodec(mode, ring)
	if err != nil {
		return err
	}
	nodetoken.Init(c)
	// The CLI runs before package logger initialization, so use log.Printf.
	log.Printf("node-token encryption enabled (mode=%s, active-key=%s)", config.GetNodeTokenEncryptionMode(), c.ActiveKeyID())
	return nil
}

// runWebServer initializes and starts the web server for the panel.
func runWebServer() {
	log.Printf("Starting %v %v", config.GetName(), config.GetPanelVersion())

	switch config.GetLogLevel() {
	case config.Debug:
		logger.InitLogger(logging.DEBUG)
	case config.Info:
		logger.InitLogger(logging.INFO)
	case config.Notice:
		logger.InitLogger(logging.NOTICE)
	case config.Warning:
		logger.InitLogger(logging.WARNING)
	case config.Error:
		logger.InitLogger(logging.ERROR)
	default:
		log.Fatalf("Unknown log level: %v", config.GetLogLevel())
	}

	_ = godotenv.Load()

	for _, line := range sys.ApplyMemoryTuning() {
		logger.Info(line)
	}

	if os.Getenv("PXPANEL_PPROF") == "true" {
		go func() {
			logger.Info("pprof profiling server listening on 127.0.0.1:6060")
			if err := http.ListenAndServe("127.0.0.1:6060", nil); err != nil {
				logger.Warning("pprof server stopped: ", err)
			}
		}()
	}

	if err := initNodeTokenCrypto(); err != nil {
		log.Fatalf("Error initializing node-token encryption: %v", err)
	}

	err := database.InitDB(config.GetDBPath())
	if err != nil {
		log.Fatalf("Error initializing database: %v", err)
	}
	// Hand the same handle to the VPN infrastructure subtree (radius/rbridge/
	// range/defaults/accounts/manifest resolve it through vpn.DB(); none of them
	// import internal/database, which is what keeps them cross-compilable).
	vpn.SetDB(database.GetDB)
	// Created here, not in InitDB: a CLI call's output is often piped away, and
	// this log is the one place an operator reads the first login from.
	username, password, err := database.EnsureFirstUser()
	if err != nil {
		log.Fatalf("Error creating the first panel user: %v", err)
	}
	if password != "" {
		log.Printf("No panel user existed, so one was generated. Username: %s  Password: %s  (shown once; change it in Panel Settings)", username, password)
	}

	server := web.NewServer(sub.NewLinkProvider())
	global.SetWebServer(server)
	// The root-only control socket the `pxpanel ctl` CLI drives Xray and the
	// daemons through (vpn-ui StartControlSocket). Started before the servers,
	// so it is already answering by the time the panel is up, and NON-FATAL on
	// failure: it is a convenience for the CLI, and a panel carrying VPN
	// traffic without it beats a panel that refused to boot over it. The
	// server is handed in so ctl-driven Xray restarts ride RestartXray (and
	// its carrier-reassert hook), the same path the panel itself uses.
	if sockErr := startControlSocket(server); sockErr != nil {
		logger.Warning("control socket unavailable (pxpanel ctl cannot reach this panel):", sockErr)
	}
	err = server.Start()
	if err != nil {
		log.Fatalf("Error starting web server: %v", err)
	}

	sub.SetDistFS(web.EmbeddedDist())
	subServer := sub.NewServer()
	global.SetSubServer(subServer)
	err = subServer.Start()
	if err != nil {
		log.Fatalf("Error starting sub server: %v", err)
	}

	sigCh := make(chan os.Signal, 8)
	// Trap shutdown signals
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGTERM, sys.SIGUSR1, os.Interrupt)
	global.SetRestartHook(func() {
		select {
		case sigCh <- syscall.SIGHUP:
		default:
		}
	})

	var stopTunnelHealthMonitor context.CancelFunc
	monitorCfg := tunnelmonitor.ConfigFromEnv()
	if monitorCfg.Enabled {
		if monitorCfg.ProxyURL == "" {
			logger.Warning("Tunnel health monitor enabled without PXPANEL_TUNNEL_HEALTH_PROXY: the probe measures host connectivity, not the xray tunnel, so failures will restart xray without fixing host network issues")
		}

		monitorCtx, cancel := context.WithCancel(context.Background())
		stopTunnelHealthMonitor = cancel

		monitor, err := tunnelmonitor.New(monitorCfg, func(_ context.Context) error {
			logger.Warning("Tunnel health monitor threshold reached, restarting xray-core")
			return server.RestartXray()
		})
		if err != nil {
			logger.Warning("Tunnel health monitor disabled: ", err)
		} else {
			go monitor.Run(monitorCtx)
		}
	}
	for {
		sig := <-sigCh

		switch sig {
		case syscall.SIGHUP:
			logger.Info("Received SIGHUP signal. Restarting servers...")

			err := server.StopPanelOnly()
			if err != nil {
				logger.Debug("Error stopping web server:", err)
			}
			err = subServer.Stop()
			if err != nil {
				logger.Debug("Error stopping sub server:", err)
			}

			server = web.NewServer(sub.NewLinkProvider())
			global.SetWebServer(server)
			err = server.StartPanelOnly()
			if err != nil {
				log.Fatalf("Error restarting web server: %v", err)
			}
			log.Println("Web server restarted successfully.")

			sub.SetDistFS(web.EmbeddedDist())
			subServer = sub.NewServer()
			global.SetSubServer(subServer)
			err = subServer.Start()
			if err != nil {
				log.Fatalf("Error restarting sub server: %v", err)
			}
			log.Println("Sub server restarted successfully.")
		case sys.SIGUSR1:
			logger.Info("Received USR1 signal, restarting xray-core...")
			err := server.RestartXray()
			if err != nil {
				logger.Error("Failed to restart xray-core:", err)
			}

		default:
			if stopTunnelHealthMonitor != nil {
				stopTunnelHealthMonitor()
			}

			// --- FIX FOR TELEGRAM BOT CONFLICT (409) on full shutdown ---
			tgbot.StopBot()
			// ------------------------------------------------------------

			if err := server.Stop(); err != nil {
				logger.Error("Server shutdown failed:", err)
			}
			_ = subServer.Stop()
			log.Println("Shutting down servers.")
			return
		}
	}
}

// resetSetting resets all panel settings to their default values.
func resetSetting() error {
	err := database.InitDB(config.GetDBPath())
	if err != nil {
		fmt.Println("Failed to initialize database:", err)
		return err
	}

	settingService := service.SettingService{}
	err = settingService.ResetSettings()
	if err != nil {
		fmt.Println("Failed to reset settings:", err)
		return err
	} else {
		fmt.Println("Settings successfully reset.")
	}
	listInboundsOnPanelPorts()
	return nil
}

// inboundSharesTCPListener reports whether an inbound's transport family binds
// the same TCP socket the panel holds. The panel's web and subscription
// listeners are TCP; mKCP and QUIC (hysteria, hysteria2, tuic) transports and
// the WireGuard bindings live in the UDP namespace and cannot block them.
func inboundSharesTCPListener(ib *model.Inbound) bool {
	switch ib.Protocol {
	case model.WireGuard, model.Hysteria, model.AmneziaWG, model.TUIC:
		return false
	case model.MTProto:
		// The mtg sidecar serves the port over TCP.
		return true
	}
	var parsed struct {
		Network string `json:"network"`
	}
	if json.Unmarshal([]byte(ib.StreamSettings), &parsed) == nil {
		switch strings.ToLower(parsed.Network) {
		case "kcp", "quic":
			return false
		}
	}
	return true
}

// listInboundsOnPanelPorts prints every enabled local inbound that binds a
// socket the panel itself holds after the reset. The reset is the way back
// into a panel whose port was forgotten, so it must not be refused — it names
// what collides instead: Xray cannot start until one of the two moves.
// Disabled inbounds are left out: they bind nothing, and enabling one onto a
// panel port is refused by the port check.
func listInboundsOnPanelPorts() {
	settingService := service.SettingService{}
	webPort, err := settingService.GetListenPort()
	if err != nil || webPort <= 0 {
		return
	}
	webListen, _ := settingService.GetListen()
	ports := []int{webPort}
	type panelSocket struct {
		port   int
		listen string
	}
	sockets := []panelSocket{{port: webPort, listen: webListen}}
	if subEnable, _ := settingService.GetSubEnable(); subEnable {
		if subPort, err := settingService.GetSubPort(); err == nil && subPort > 0 {
			subListen, _ := settingService.GetSubListen()
			ports = append(ports, subPort)
			sockets = append(sockets, panelSocket{port: subPort, listen: subListen})
		}
	}

	var rows []*model.Inbound
	if err := database.GetDB().Model(model.Inbound{}).
		Where("node_id IS NULL AND enable = ? AND port IN ?", true, ports).
		Order("id").Find(&rows).Error; err != nil {
		return
	}
	for _, row := range rows {
		if !inboundSharesTCPListener(row) {
			continue
		}
		for _, socket := range sockets {
			if row.Port != socket.port {
				continue
			}
			// The panel listen and the inbound listen overlap unless both name
			// concrete addresses that differ (the semantics port_conflict.go
			// applies, mirrored here read-only; the any-address spellings and
			// empty listens are wildcards).
			if !isAnyListenAddr(socket.listen) && !isAnyListenAddr(row.Listen) &&
				!strings.EqualFold(socket.listen, row.Listen) {
				continue
			}
			name := row.Remark
			if name == "" {
				name = row.Tag
			}
			if name == "" {
				name = fmt.Sprintf("#%d", row.Id)
			} else {
				name = fmt.Sprintf("'%s' (#%d)", name, row.Id)
			}
			listen := row.Listen
			if listen == "" {
				listen = "*"
			}
			fmt.Printf("Warning: inbound %s is on %s port %d — the panel itself now listens there; Xray cannot start until one of the two moves\n",
				name, listen, row.Port)
		}
	}
}

// isAnyListenAddr reports whether an explicit listen address still covers every
// interface (the any-address spellings port_conflict.go treats as wildcard).
func isAnyListenAddr(listen string) bool {
	switch strings.ToLower(strings.TrimSpace(listen)) {
	case "", "0.0.0.0", "::", "::/0":
		return true
	}
	return false
}

// showSetting displays the current panel settings if show is true.
func showSetting(show bool) {
	if show {
		settingService := service.SettingService{}
		port, err := settingService.GetPort()
		if err != nil {
			fmt.Println("get current port failed, error info:", err)
		}

		webBasePath, err := settingService.GetBasePath()
		if err != nil {
			fmt.Println("get webBasePath failed, error info:", err)
		}

		certFile, err := settingService.GetCertFile()
		if err != nil {
			fmt.Println("get cert file failed, error info:", err)
		}
		keyFile, err := settingService.GetKeyFile()
		if err != nil {
			fmt.Println("get key file failed, error info:", err)
		}

		userService := panel.UserService{}
		hasDefaultCredential, err := userService.HasDefaultCredential()
		if err != nil {
			fmt.Println("get current user info failed, error info:", err)
		}

		fmt.Println("current panel settings as follows:")
		if certFile == "" || keyFile == "" {
			fmt.Println("Warning: Panel is not secure with SSL")
		} else {
			fmt.Println("Panel is secure with SSL")
		}

		fmt.Println("hasDefaultCredential:", hasDefaultCredential)
		fmt.Println("port:", port)
		fmt.Println("webBasePath:", webBasePath)
	}
}

// updateTgbotEnableSts enables or disables the Telegram bot notifications based on the status parameter.
func updateTgbotEnableSts(status bool) {
	settingService := service.SettingService{}
	currentTgSts, err := settingService.GetTgbotEnabled()
	if err != nil {
		fmt.Println(err)
		return
	}
	logger.Infof("current enabletgbot status[%v],need update to status[%v]", currentTgSts, status)
	if currentTgSts != status {
		err := settingService.SetTgbotEnabled(status)
		if err != nil {
			fmt.Println(err)
			return
		} else {
			logger.Infof("SetTgbotEnabled[%v] success", status)
		}
	}
}

// updateTgbotSetting updates Telegram bot settings including token, chat ID, and runtime schedule.
func updateTgbotSetting(tgBotToken string, tgBotChatid string, tgBotRuntime string) {
	err := database.InitDB(config.GetDBPath())
	if err != nil {
		fmt.Println("Error initializing database:", err)
		return
	}

	settingService := service.SettingService{}

	if tgBotToken != "" {
		err := settingService.SetTgBotToken(tgBotToken)
		if err != nil {
			fmt.Printf("Error setting Telegram bot token: %v\n", err)
			return
		}
		logger.Info("Successfully updated Telegram bot token.")
	}

	if tgBotRuntime != "" {
		err := settingService.SetTgbotRuntime(tgBotRuntime)
		if err != nil {
			fmt.Printf("Error setting Telegram bot runtime: %v\n", err)
			return
		}
		logger.Infof("Successfully updated Telegram bot runtime to [%s].", tgBotRuntime)
	}

	if tgBotChatid != "" {
		err := settingService.SetTgBotChatId(tgBotChatid)
		if err != nil {
			fmt.Printf("Error setting Telegram bot chat ID: %v\n", err)
			return
		}
		logger.Info("Successfully updated Telegram bot chat ID.")
	}
}

// encryptNodeTokens re-encrypts stored tokens after enablement or rotation.
// It requires migration|required mode and a configured key.
func encryptNodeTokens() {
	_ = godotenv.Load()
	if err := initNodeTokenCrypto(); err != nil {
		fmt.Println("node-token encryption init failed:", err)
		os.Exit(1)
	}
	if err := database.InitDB(config.GetDBPath()); err != nil {
		fmt.Println("database initialization failed:", err)
		os.Exit(1)
	}
	changed, skipped, err := (&service.NodeService{}).MigrateNodeTokensToActiveKey()
	if err != nil {
		fmt.Println("token migration failed:", err)
		os.Exit(1)
	}
	fmt.Printf("node-token migration complete: %d re-encrypted, %d already current/skipped\n", changed, skipped)
}

// updateSetting updates various panel settings including port, credentials, base path, listen IP, and two-factor authentication.
func updateSetting(port int, username string, password string, webBasePath string, listenIP string, resetTwoFactor bool) error {
	err := database.InitDB(config.GetDBPath())
	if err != nil {
		fmt.Println("Database initialization failed:", err)
		return err
	}

	settingService := service.SettingService{}
	userService := panel.UserService{}

	if port > 0 {
		err := settingService.SetPort(port)
		if err != nil {
			fmt.Println("Failed to set port:", err)
		} else {
			fmt.Printf("Port set successfully: %v\n", port)
		}
	}

	if username != "" || password != "" {
		err := userService.UpdateFirstUser(username, password)
		if err != nil {
			fmt.Println("Failed to update username and password:", err)
		} else {
			fmt.Println("Username and password updated successfully")
		}
	}

	if webBasePath != "" {
		err := settingService.SetBasePath(webBasePath)
		if err != nil {
			fmt.Println("Failed to set base URI path:", err)
		} else {
			fmt.Println("Base URI path set successfully")
		}
	}

	if resetTwoFactor {
		err := settingService.SetTwoFactorEnable(false)

		if err != nil {
			fmt.Println("Failed to reset two-factor authentication:", err)
		} else {
			_ = settingService.SetTwoFactorToken("")
			fmt.Println("Two-factor authentication reset successfully")
		}
	}

	if listenIP != "" {
		err := settingService.SetListen(listenIP)
		if err != nil {
			fmt.Println("Failed to set listen IP:", err)
		} else {
			fmt.Printf("listen %v set successfully\n", listenIP)
		}
	}

	return nil
}

// updateCert updates the SSL certificate files for the panel.
func updateCert(publicKey string, privateKey string) {
	err := database.InitDB(config.GetDBPath())
	if err != nil {
		fmt.Println(err)
		return
	}

	if (privateKey != "" && publicKey != "") || (privateKey == "" && publicKey == "") {
		settingService := service.SettingService{}
		err = settingService.SetCertFile(publicKey)
		if err != nil {
			fmt.Println("set certificate public key failed:", err)
		} else {
			fmt.Println("set certificate public key success")
		}

		err = settingService.SetKeyFile(privateKey)
		if err != nil {
			fmt.Println("set certificate private key failed:", err)
		} else {
			fmt.Println("set certificate private key success")
		}

		err = settingService.SetSubCertFile(publicKey)
		if err != nil {
			fmt.Println("set certificate for subscription public key failed:", err)
		} else {
			fmt.Println("set certificate for subscription public key success")
		}

		err = settingService.SetSubKeyFile(privateKey)
		if err != nil {
			fmt.Println("set certificate for subscription private key failed:", err)
		} else {
			fmt.Println("set certificate for subscription private key success")
		}
	} else {
		fmt.Println("both public and private key should be entered.")
	}
}

// basePathRandom suggests an 18-character path segment the way the install
// menu does, drawn with crypto/rand over an unambiguous alphabet.
func basePathRandom() string {
	const charset = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 18)
	if _, err := crand.Read(b); err != nil {
		return ""
	}
	for i := range b {
		b[i] = charset[int(b[i])%len(charset)]
	}
	return string(b)
}

// normalizeAndValidateBasePath applies the panel's own leading/trailing-slash
// normalization to a typed value and refuses what the router could never serve
// or what would smuggle a path past the prefix: whitespace and control
// characters, percent/escape characters, and empty or dot segments.
func normalizeAndValidateBasePath(input string) (string, error) {
	p := strings.TrimSpace(input)
	if p == "" {
		// The flow treats empty input as "generate a random one" before it ever
		// calls this; a blank value that reaches the validator must not move
		// the panel to the root path silently.
		return "", fmt.Errorf("empty path segment")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	body := strings.Trim(p, "/")
	if body == "" {
		// The root path is the panel's own stored default shape.
		return "/", nil
	}
	for _, seg := range strings.Split(body, "/") {
		if seg == "" {
			return "", fmt.Errorf("empty path segment")
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("dot segment %q can escape the base path", seg)
		}
		for _, r := range seg {
			if r <= 0x20 || r >= 0x7f || r == '"' || r == '\'' || r == '%' || r == '?' || r == '#' || r == '\\' {
				return "", fmt.Errorf("character %q is not allowed in the base path", string(r))
			}
		}
	}
	return p, nil
}

// setBasePathFlow changes the web base path interactively: offer a random
// suggestion or accept a typed value, validate it, show the URL it produces,
// and only persist after confirmation. A failed write is never reported as
// success: the flow reads the value back before it claims the change.
func setBasePathFlow() error {
	if err := database.InitDB(config.GetDBPath()); err != nil {
		fmt.Println("Failed to initialize database:", err)
		return err
	}
	settingService := service.SettingService{}
	current, err := settingService.GetBasePath()
	if err != nil {
		fmt.Println("get webBasePath failed, error info:", err)
	}
	fmt.Println("current webBasePath:", current)

	reader := bufio.NewReader(os.Stdin)
	fmt.Print("Enter a new web base path (press Enter to generate a random one): ")
	line, _ := reader.ReadString('\n')
	input := strings.TrimSpace(line)

	chosen := input
	if chosen == "" {
		chosen = basePathRandom()
		if chosen == "" {
			err := fmt.Errorf("could not generate a random base path")
			fmt.Println(err)
			return err
		}
		fmt.Println("generated webBasePath:", chosen)
	}
	normalized, err := normalizeAndValidateBasePath(chosen)
	if err != nil {
		fmt.Println("invalid base path:", err)
		return err
	}

	port, err := settingService.GetListenPort()
	if err != nil {
		port = 0
	}
	fmt.Printf("the panel will then answer at http(s)://<host>:%d%s\n", port, normalized)
	fmt.Print("apply this web base path? (y/N): ")
	confirm, _ := reader.ReadString('\n')
	confirm = strings.ToLower(strings.TrimSpace(confirm))
	if confirm != "y" && confirm != "yes" {
		fmt.Println("aborted; the base path is unchanged.")
		return nil
	}

	if err := settingService.SetBasePath(normalized); err != nil {
		fmt.Println("Failed to set base URI path:", err)
		return err
	}
	stored, err := settingService.GetBasePath()
	if err != nil || stored != normalized {
		fmt.Println("the base path did not persist (read back:", stored, "):", err)
		return fmt.Errorf("the base path did not persist")
	}
	fmt.Println("Base URI path set successfully:", normalized)
	fmt.Println("Restart the panel to apply it.")
	return nil
}

// GetCertificate displays the current SSL certificate settings if getCert is true.
func GetCertificate(getCert bool) {
	if getCert {
		settingService := service.SettingService{}
		certFile, err := settingService.GetCertFile()
		if err != nil {
			fmt.Println("get cert file failed, error info:", err)
		}
		keyFile, err := settingService.GetKeyFile()
		if err != nil {
			fmt.Println("get key file failed, error info:", err)
		}

		fmt.Println("cert:", certFile)
		fmt.Println("key:", keyFile)
	}
}

// GetListenIP displays the current panel listen IP address if getListen is true.
func GetListenIP(getListen bool) {
	if getListen {

		settingService := service.SettingService{}
		ListenIP, err := settingService.GetListen()
		if err != nil {
			log.Printf("Failed to retrieve listen IP: %v", err)
			return
		}

		fmt.Println("listenIP:", ListenIP)
	}
}

func GetApiToken(getApiToken bool, tokenName, tokenScope string) {
	if !getApiToken {
		return
	}
	// An explicit name applies to both branches below; without one each keeps
	// the name it already used, so every existing invocation is unaffected.
	name := strings.TrimSpace(tokenName)
	err := database.InitDB(config.GetDBPath())
	if err != nil {
		fmt.Println("open database failed, error info:", err)
		return
	}
	apiTokenService := panel.ApiTokenService{}
	tokens, err := apiTokenService.List()
	if err != nil {
		fmt.Println("get apiToken failed, error info:", err)
		return
	}
	if len(tokens) > 0 {
		fmt.Printf("There are %d API token(s) configured. Existing tokens cannot be retrieved in plaintext because only hashes are stored.\n", len(tokens))
		fmt.Println("If you have lost your token, you can manage and generate new tokens through the Panel UI (Settings -> API Tokens).")

		// Rotate one token per name so repeated calls cannot pile up
		// indefinitely many admin-equivalent tokens that never expire.
		rotated := name
		if rotated == "" {
			rotated = cliFallbackTokenName
		}
		created, err := apiTokenService.RecreateByName(rotated, tokenScope)
		if err != nil {
			fmt.Println("Failed to create a fallback API token:", err)
			return
		}
		fmt.Printf("\nThe API token %q has been regenerated (any previous one is now invalid):\n", rotated)
		fmt.Println("apiToken:", created.Token)
		return
	}
	if name == "" {
		name = installTokenName
	}
	created, err := apiTokenService.Create(name, tokenScope, 0)
	if err != nil {
		fmt.Println("create apiToken failed, error info:", err)
		return
	}
	fmt.Println("apiToken:", created.Token)
}

// migrateDb performs database migration operations for the panel.
func migrateDb() {
	inboundService := service.InboundService{}

	logger.InitLogger(logging.INFO)
	err := database.InitDB(config.GetDBPath())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Start migrating database...")
	inboundService.MigrateDB()
	// Legacy VPN settings lift (vpn-ui MigrateDB's tail): fill each protocol's
	// missing settings keys, for databases that arrive already old (restored
	// backup, imported foreign DB) and would otherwise stay that way until the
	// panel's next save.
	runVpnSettingsLift()
	fmt.Println("Migration done!")
}

// loadServiceEnvFile loads the systemd EnvironmentFile so CLI subcommands like
// "pxpanel setting" hit the same database backend as the panel. godotenv.Load does
// not override variables already in the environment, so it is a no-op for the
// systemd-managed service.
func loadServiceEnvFile() {
	for _, path := range config.GetEnvFilePaths() {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := godotenv.Load(path); err != nil {
			log.Printf("warning: failed to load env file %s: %v", path, err)
		}
		return
	}
}

// main is the entry point of the application.
// It parses command-line arguments to run the web server, migrate database, or update settings.
func main() {
	loadServiceEnvFile()

	if len(os.Args) < 2 {
		runWebServer()
		return
	}

	var showVersion bool
	flag.BoolVar(&showVersion, "v", false, "show version")

	runCmd := flag.NewFlagSet("run", flag.ExitOnError)

	migrateDbCmd := flag.NewFlagSet("migrate-db", flag.ExitOnError)
	var migrateDsn string
	var migrateSrc string
	var migrateDump string
	var migrateRestore string
	var migrateOut string
	migrateDbCmd.StringVar(&migrateDsn, "dsn", "", "Destination PostgreSQL DSN (postgres://user:pass@host:port/db?sslmode=disable)")
	migrateDbCmd.StringVar(&migrateSrc, "src", "", "Source SQLite file (defaults to the configured pxpanel.db)")
	migrateDbCmd.StringVar(&migrateDump, "dump", "", "Write a portable SQL text dump of --src to this file (.db -> .dump)")
	migrateDbCmd.StringVar(&migrateRestore, "restore", "", "Rebuild a SQLite database from this SQL text dump (.dump -> .db); requires --out")
	migrateDbCmd.StringVar(&migrateOut, "out", "", "Destination SQLite file for --restore (must not already exist)")

	settingCmd := flag.NewFlagSet("setting", flag.ExitOnError)
	var port int
	var username string
	var password string
	var webBasePath string
	var listenIP string
	var getListen bool
	var webCertFile string
	var webKeyFile string
	var tgbottoken string
	var tgbotchatid string
	var enabletgbot bool
	var tgbotRuntime string
	var reset bool
	var show bool
	var getCert bool
	var getApiToken bool
	var tokenName string
	var tokenScope string
	var resetTwoFactor bool
	var setBasePath bool
	settingCmd.BoolVar(&reset, "reset", false, "Reset all settings")
	settingCmd.BoolVar(&show, "show", false, "Display current settings")
	settingCmd.BoolVar(&setBasePath, "setBasePath", false, "Interactive flow: set the web base path with a random suggestion or a typed value, validated and confirmed before it persists")
	settingCmd.IntVar(&port, "port", 0, "Set panel port number")
	settingCmd.StringVar(&username, "username", "", "Set login username")
	settingCmd.StringVar(&password, "password", "", "Set login password")
	settingCmd.StringVar(&webBasePath, "webBasePath", "", "Set base path for Panel")
	settingCmd.StringVar(&listenIP, "listenIP", "", "set panel listenIP IP")
	settingCmd.BoolVar(&resetTwoFactor, "resetTwoFactor", false, "Reset two-factor authentication settings")
	settingCmd.BoolVar(&getListen, "getListen", false, "Display current panel listenIP IP")
	settingCmd.BoolVar(&getCert, "getCert", false, "Display current certificate settings")
	// cert -selfsign: generate a self-signed TLS pair for the panel and enable
	// HTTPS (vpn-ui's -selfsign). Registered on the shared flag set, handled
	// only by the cert verb.
	var selfSignCert bool
	settingCmd.BoolVar(&selfSignCert, "selfsign", false, "Generate a self-signed TLS cert for the panel and enable HTTPS (cert verb)")
	settingCmd.BoolVar(&getApiToken, "getApiToken", false, "Print an API token for CLI use, regenerating it and invalidating the previous one; on a panel with no tokens yet it mints one instead")
	settingCmd.StringVar(&tokenName, "tokenName", "", "Name of the token -getApiToken acts on (default: "+cliFallbackTokenName+", or "+installTokenName+" on a panel with no tokens)")
	settingCmd.StringVar(&tokenScope, "tokenScope", "", "Scope of the token -getApiToken issues: admin, monitor or node-sync (default: the scope of the token it replaces, or admin for a new one)")
	settingCmd.StringVar(&webCertFile, "webCert", "", "Set path to public key file for panel")
	settingCmd.StringVar(&webKeyFile, "webCertKey", "", "Set path to private key file for panel")
	settingCmd.StringVar(&tgbottoken, "tgbottoken", "", "Set token for Telegram bot")
	settingCmd.StringVar(&tgbotRuntime, "tgbotRuntime", "", "Set cron time for Telegram bot notifications")
	settingCmd.StringVar(&tgbotchatid, "tgbotchatid", "", "Set chat ID for Telegram bot notifications")
	settingCmd.BoolVar(&enabletgbot, "enabletgbot", false, "Enable notifications via Telegram bot")

	oldUsage := flag.Usage
	flag.Usage = func() {
		oldUsage()
		fmt.Print(commandHelp())
	}

	flag.Parse()
	if showVersion {
		fmt.Println(config.GetPanelVersion())
		return
	}

	switch os.Args[1] {
	case "run":
		err := runCmd.Parse(os.Args[2:])
		if err != nil {
			fmt.Println(err)
			return
		}
		runWebServer()
	case "install-awg-kernel":
		installAmneziaWGKernelModule()
	case "migrate":
		migrateDb()
	case "encrypt-tokens":
		encryptNodeTokens()
	case "migrate-db":
		if err := migrateDbCmd.Parse(os.Args[2:]); err != nil {
			fmt.Println(err)
			return
		}
		src := migrateSrc
		if src == "" {
			src = config.GetDBPath()
		}
		switch {
		case migrateDump != "":
			if err := database.DumpSQLite(src, migrateDump); err != nil {
				fmt.Println("dump failed:", err)
				os.Exit(1)
			}
			fmt.Printf("Dumped %s -> %s\n", src, migrateDump)
		case migrateRestore != "":
			if migrateOut == "" {
				fmt.Println("--out is required when using --restore: the destination .db path (must not exist)")
				return
			}
			if err := database.RestoreSQLite(migrateRestore, migrateOut); err != nil {
				fmt.Println("restore failed:", err)
				os.Exit(1)
			}
			fmt.Printf("Restored %s -> %s\n", migrateRestore, migrateOut)
		case migrateDsn != "":
			if err := database.MigrateData(src, migrateDsn); err != nil {
				fmt.Println("migration failed:", err)
				os.Exit(1)
			}
		default:
			fmt.Println("nothing to do: pass --dump <file>, --restore <file> --out <db>, or --dsn <postgres-dsn>")
		}
	case "setting":
		err := settingCmd.Parse(os.Args[2:])
		if err != nil {
			fmt.Println(err)
			return
		}
		// flag stops parsing at the first non-flag argument, so the `-getApiToken true`
		// form drops every flag written after it. Say so instead of acting on a default.
		if rest := settingCmd.Args(); len(rest) > 0 {
			fmt.Printf("warning: ignored %q and any flags after it; put flags before positional arguments\n", strings.Join(rest, " "))
		}
		switch {
		case setBasePath:
			if err = setBasePathFlow(); err != nil {
				return
			}
		case reset:
			if err = resetSetting(); err != nil {
				return
			}
		default:
			if err = updateSetting(port, username, password, webBasePath, listenIP, resetTwoFactor); err != nil {
				return
			}
		}
		if webCertFile != "" || webKeyFile != "" {
			updateCert(webCertFile, webKeyFile)
		}
		if show {
			showSetting(show)
		}
		if getListen {
			GetListenIP(getListen)
		}
		if getCert {
			GetCertificate(getCert)
		}
		if getApiToken {
			GetApiToken(getApiToken, tokenName, tokenScope)
		}
		if (tgbottoken != "") || (tgbotchatid != "") || (tgbotRuntime != "") {
			updateTgbotSetting(tgbottoken, tgbotchatid, tgbotRuntime)
		}
		if enabletgbot {
			updateTgbotEnableSts(enabletgbot)
		}
	case "cert":
		err := settingCmd.Parse(os.Args[2:])
		if err != nil {
			fmt.Println(err)
			return
		}
		switch {
		case reset:
			updateCert("", "")
		case selfSignCert:
			generateSelfSignedPanelCert()
		default:
			updateCert(webCertFile, webKeyFile)
		}
	case "info":
		runInfo(os.Args[2:])
	case "ctl":
		runCtl(os.Args[2:])
	case "openvpn-auth":
		runOpenvpnAuth()
	case "openvpn-connect":
		runOpenvpnConnect()
	case "openvpn-disconnect":
		runOpenvpnDisconnect()
	case "openvpn-evict":
		runOpenvpnEvict()
	default:
		fmt.Println("Invalid subcommands")
		fmt.Println()
		runCmd.Usage()
		fmt.Println()
		settingCmd.Usage()
	}
}

func commandHelp() string {
	return `
Commands:
    run            run web panel
    migrate        migrate the database schema from an older panel version
                   and lift legacy VPN settings onto the current shape
    migrate-db     SQLite <-> .dump (--dump/--restore) or copy into PostgreSQL (--dsn)
    encrypt-tokens encrypt node bearer tokens with the configured active key
    setting        set settings; -setBasePath runs an interactive flow that
                   offers a random or typed web base path, validates it and
                   persists it only after confirmation; -reset puts the panel
                   back on its default ports and lists the inbounds those
                   ports collide with
    cert           panel TLS: -webCert <cert> -webCertKey <key>,
                   -selfsign (generate a self-signed pair), -reset (clear)
    info           show the panel login, service state and core status
                   (--json for scripts, --get <field> for one raw value)
    ctl <cmd>      control the RUNNING panel over its socket:
                   ping, xray.start, xray.stop, xray.restart,
                   cores.restart-all, cores.status
    openvpn-auth|openvpn-connect|openvpn-disconnect|openvpn-evict
                   OpenVPN hook entry points, invoked by the generated
                   server configs (not meant to be run by hand)
    install-awg-kernel
                   build and install the AmneziaWG kernel module (required for
                   an AmneziaWG inbound's kernel mode)
`
}

//go:embed scripts/install-amneziawg-kernel.sh
var installAwgKernelScript []byte

// installAmneziaWGKernelModule runs the bundled module installer.
// It needs a terminal for its apt and DKMS build output.
func installAmneziaWGKernelModule() {
	if runtime.GOOS != "linux" {
		fmt.Println("the AmneziaWG kernel module is Linux-only")
		return
	}
	if os.Geteuid() != 0 {
		exe, err := os.Executable()
		if err != nil || exe == "" {
			exe = "/usr/local/pxpanel/pxpanel"
		}
		fmt.Println("run as root: sudo " + exe + " install-awg-kernel")
		return
	}

	f, err := os.CreateTemp("", "install-amneziawg-kernel-*.sh")
	if err != nil {
		fmt.Println("could not stage the installer:", err)
		return
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(installAwgKernelScript); err != nil {
		f.Close()
		fmt.Println("could not write the installer:", err)
		return
	}
	f.Close()

	// No timeout: an apt+dkms build legitimately runs for minutes.
	cmd := exec.CommandContext(context.Background(), "bash", f.Name())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil {
		fmt.Println("install failed:", err)
		os.Exit(1)
	}
}
