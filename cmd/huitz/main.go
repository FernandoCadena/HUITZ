// Command huitz runs the HUITZ backend: the SQLite stores, the autonomous
// engine, and the JSON HTTP API. HUITZ — AI Offensive Security — automates
// authorized penetration testing by driving AI models through a guarded loop.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/fernandocadena/huitz/internal/api"
	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/engine"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/itztli"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/notify"
	"github.com/fernandocadena/huitz/internal/oob"
	"github.com/fernandocadena/huitz/internal/proxy"
	"github.com/fernandocadena/huitz/internal/report"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/sast"
	"github.com/fernandocadena/huitz/internal/scope"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/store"
	"github.com/fernandocadena/huitz/internal/stream"
	"github.com/fernandocadena/huitz/internal/tools"
	"github.com/fernandocadena/huitz/internal/web"
	"github.com/fernandocadena/huitz/internal/websearch"
)

var version = "0.1.0"

func main() {
	// Extra tool directories (HUITZ_TOOL_PATH) are prepended to PATH up front so
	// every command — doctor's lookup and the sandbox's execution alike — finds
	// tools installed outside the standard dirs (e.g. ~/go/bin, pipx).
	if extra := strings.TrimSpace(os.Getenv("HUITZ_TOOL_PATH")); extra != "" {
		_ = os.Setenv("PATH", extra+":"+os.Getenv("PATH"))
	}

	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		if err := serve(); err != nil {
			fmt.Fprintln(os.Stderr, "huitz:", err)
			os.Exit(1)
		}
	case "doctor":
		doctor()
	case "evidence":
		if err := evidenceCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "huitz:", err)
			os.Exit(1)
		}
	case "report":
		if err := reportCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, brand.Name+": "+err.Error())
			os.Exit(1)
		}
	case "retest":
		if err := retestCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "huitz:", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Printf("%s %s (%s)\n", brand.Name, version, brand.Descriptor)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`HUITZ — AI Offensive Security

Usage:
  huitz serve            Run the API server and autonomous engine (default)
  huitz doctor           Report which catalog (Kali) tools are installed
  huitz evidence verify  Re-verify the tamper-evident evidence ledger
                         (optionally: huitz evidence verify <task-id>)
  huitz retest <id>      Re-verify a finding by re-running its proof
  huitz report <id>      Render an engagement report (--format md|html --out path)
  huitz version          Print the version
  huitz help             Show this help

Configuration is read from the environment (see README): HUITZ_ADDR, HUITZ_DB,
HUITZ_LLM_PROVIDER, HUITZ_LLM_MODEL, HUITZ_LLM_API_KEY, HUITZ_API_TOKEN,
HUITZ_ALLOW_TOOL_EXEC, HUITZ_SKILLS_DIR, ...
`)
}

// doctor reports host tool coverage so an operator knows what HUITZ can drive
// on this machine (intended to run natively on Kali Linux).
func doctor() {
	cov := tools.Survey()
	fmt.Printf("%s doctor — host tool coverage\n", brand.Name)
	fmt.Printf("  installed: %d / %d catalog tools\n", cov.Installed, cov.Total)
	fmt.Println("\n  present:")
	for _, i := range tools.Discover() {
		if i.Present {
			fmt.Printf("    ✓ %-14s %s\n", i.Name, i.Path)
		}
	}
	if len(cov.Missing) > 0 {
		fmt.Println("\n  missing (install on Kali to widen coverage):")
		fmt.Printf("    %s\n", strings.Join(cov.Missing, ", "))
	}

	// SAST (pre-pentest static analysis) readiness.
	cfg, _ := config.Load()
	sc := sast.Scanner{ToolDir: cfg.SASTDir}
	fmt.Println("\n  SAST (pre-pentest static analysis):")
	if ok, why := sc.Available(); ok {
		fmt.Printf("    ✓ scanner ready (%s)\n", cfg.SASTDir)
	} else {
		fmt.Printf("    ✗ %s\n", why)
	}
	if cfg.SourceDir == "" {
		fmt.Println("    source dir: not set (set HUITZ_SOURCE_DIR to enable run_sast before the pentest)")
	} else {
		fmt.Printf("    source dir: %s\n", cfg.SourceDir)
	}
}

// evidenceDir is where the tamper-evident ledger blobs and signing key live.
func evidenceDir(cfg config.Config) string {
	return filepath.Join(cfg.DataDir, "evidence")
}

// buildEngine wires the autonomous engine with its Tier-1 evidence ledger and
// (when enabled) the scope-enforcing egress proxy CA. Shared by serve and the
// one-shot CLI commands so they behave identically.
func buildEngine(cfg config.Config, st *store.Store, reg *skills.Registry) (*engine.Engine, error) {
	eng := engine.New(st, cfg, reg)
	eng.Stream = stream.New()
	eng.Search = websearch.New(websearch.Config{
		Provider: cfg.SearchProvider, APIKey: cfg.SearchAPIKey, BaseURL: cfg.SearchURL,
	})
	eng.Notify = notify.New(notify.Config{
		WebhookURL: cfg.NotifyWebhook,
		SMTPHost:   cfg.SMTPHost, SMTPPort: cfg.SMTPPort, SMTPUser: cfg.SMTPUser,
		SMTPPass: cfg.SMTPPass, SMTPFrom: cfg.SMTPFrom, SMTPTo: cfg.SMTPTo,
	})
	led, err := evidence.New(st, evidenceDir(cfg))
	if err != nil {
		return nil, fmt.Errorf("init evidence ledger: %w", err)
	}
	eng.Evidence = led
	// LLM pool: route planner/worker/judge across named profiles with health +
	// fallback. When HUITZ_LLM_POOL is unset, use the single default profile for
	// every role.
	poolProfiles := cfg.LLMPool
	if len(poolProfiles) == 0 {
		poolProfiles = []config.LLMProfile{cfg.LLM}
	}
	if pool, perr := llm.NewPool(poolProfiles); perr != nil {
		slog.Warn("llm pool init; using single-profile factory", "err", perr.Error())
	} else {
		eng.Pool = pool
	}
	if cfg.EgressProxy {
		ca, err := proxy.LoadOrCreateCA(filepath.Join(cfg.DataDir, "ca"))
		if err != nil {
			return nil, fmt.Errorf("init egress CA: %w", err)
		}
		eng.CA = ca
		eng.Egress = true
	}
	// Execution mode: "session" runs every task's commands in one persistent
	// shell so state (cwd, env, background jobs) carries across them; the guard
	// and scope pre-check still vet each command first. Default is one-shot.
	if cfg.ExecMode == "session" {
		mgr := sandbox.NewSessionManager()
		mgr.ScopePrecheck = cfg.SandboxScopePrecheck
		eng.Sessions = mgr
		eng.Runner = func(policy *scope.Policy, extraEnv []string) sandbox.Runner {
			return mgr.Runner(cfg.AllowToolExec, policy, cfg.DataDir, cfg.RunUser, extraEnv)
		}
	}
	if !cfg.SandboxScopePrecheck {
		if cfg.EgressProxy {
			slog.Warn("sandbox argv scope pre-check is OFF; scope is enforced by the egress proxy at connection time")
		} else {
			slog.Warn("NO SCOPE ENFORCEMENT: both the sandbox scope pre-check and the egress proxy are off — tools can reach any host")
		}
	}
	// ITZTLI endpoint manager: optional post-exploitation command channel.
	if cfg.ItztliURL != "" && cfg.ItztliToken != "" {
		eng.Itztli = itztli.New(cfg.ItztliURL, cfg.ItztliToken, cfg.ItztliTLSPin, cfg.ItztliInsecure)
		slog.Info("itztli endpoint manager configured", "url", cfg.ItztliURL)
	}
	return eng, nil
}

// retestCmd implements `huitz retest <finding-id>`: re-verify a finding and
// print the verdict.
// reportCmd renders an engagement report for a company to stdout or a file.
//
//	huitz report <company-id> [--format md|html] [--out path]
func reportCmd(args []string) error {
	if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: huitz report <company-id> [--format md|html] [--out path]")
	}
	companyID := args[0]
	format, out := "md", ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--format", "-f":
			if i+1 < len(args) {
				i++
				format = strings.ToLower(args[i])
			}
		case "--out", "-o":
			if i+1 < len(args) {
				i++
				out = args[i]
			}
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	reg := skills.NewRegistry()
	_ = reg.LoadDir(envOr("HUITZ_SKILLS_DIR", "skills"))
	eng, err := buildEngine(cfg, st, reg)
	if err != nil {
		return err
	}
	m, err := report.New(st, eng.Evidence).Build(context.Background(), companyID, version)
	if err != nil {
		return err
	}
	var doc string
	switch format {
	case "html":
		doc = m.HTML()
	case "md", "markdown":
		doc = m.Markdown()
	default:
		return fmt.Errorf("unknown format %q (use md or html)", format)
	}
	if out == "" {
		fmt.Print(doc)
		return nil
	}
	if err := os.WriteFile(out, []byte(doc), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s report: wrote %s (%s, %d findings)\n", brand.Name, out, format, m.Totals())
	return nil
}

func retestCmd(args []string) error {
	if len(args) == 0 || args[0] == "" {
		return fmt.Errorf("usage: huitz retest <finding-id>")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	reg := skills.NewRegistry()
	_ = reg.LoadDir(envOr("HUITZ_SKILLS_DIR", "skills"))
	eng, err := buildEngine(cfg, st, reg)
	if err != nil {
		return err
	}
	rt, err := eng.Retest(context.Background(), args[0], "cli")
	if err != nil {
		return err
	}
	fmt.Printf("%s retest %s — outcome=%s\n", brand.Name, rt.ID, rt.Outcome)
	fmt.Printf("  commands=%d evidence=%d\n", len(rt.CommandIDs), len(rt.EvidenceIDs))
	if rt.Note != "" {
		fmt.Printf("  note: %s\n", rt.Note)
	}
	return nil
}

// evidenceCmd implements `huitz evidence verify [task-id]`.
func evidenceCmd(args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return fmt.Errorf("usage: huitz evidence verify [task-id]")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	led, err := evidence.New(st, evidenceDir(cfg))
	if err != nil {
		return err
	}
	ctx := context.Background()
	var rep evidence.Report
	if len(args) >= 2 && args[1] != "" {
		rep, err = led.Verify(ctx, args[1])
	} else {
		rep, err = led.VerifyAll(ctx)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s evidence verify — tasks=%d records=%d signed=%d key=%s\n",
		brand.Name, rep.Tasks, rep.Records, rep.Signed, led.PublicKeyHex()[:16]+"…")
	for _, p := range rep.Problems {
		fmt.Printf("  ✗ %s\n", p)
	}
	if rep.OK {
		fmt.Println("  ✓ ledger intact: content hashes, chain and signatures verified")
		return nil
	}
	return fmt.Errorf("evidence ledger FAILED verification (%d problems)", len(rep.Problems))
}

func serve() error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	// Setup token: generate one if none configured, and print it once.
	generated := false
	if cfg.APIToken == "" {
		cfg.APIToken = randomToken()
		generated = true
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}

	// Load skills: built-in dir plus an optional operator dir.
	reg := skills.NewRegistry()
	skillsDir := envOr("HUITZ_SKILLS_DIR", "skills")
	if err := reg.LoadDir(skillsDir); err != nil {
		slog.Warn("loading skills", "dir", skillsDir, "err", err.Error())
	}

	eng, err := buildEngine(cfg, st, reg)
	if err != nil {
		return err
	}
	if err := eng.SeedDefaultAgents(context.Background()); err != nil {
		slog.Warn("seed default agents", "err", err.Error())
	}

	// Out-of-band interaction webhook (optional, separate unauthenticated
	// listener reachable by targets). Wiring it onto the engine enables the
	// oob_url / oob_check agent tools.
	var oobSrv *http.Server
	if cfg.OOBEnabled {
		publicURL := cfg.OOBPublicURL
		if publicURL == "" {
			publicURL = "http://" + cfg.OOBAddr
			slog.Warn("HUITZ_OOB_PUBLIC_URL not set; deriving OOB base from HUITZ_OOB_ADDR (targets may not be able to resolve it)", "base", publicURL)
		}
		eng.OOB = oob.New(st, eng.Evidence, publicURL)
		oobSrv = &http.Server{
			Addr:              cfg.OOBAddr,
			Handler:           eng.OOB.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	srv := api.New(st, eng, reg, cfg, version)

	// Root handler: the JSON API owns /api, /healthz and /version; the web UI,
	// when enabled, owns everything else. Mounting the API as a subtree keeps
	// its bearer-token auth entirely separate from the web UI's session auth.
	apiH := srv.Handler()
	handler := apiH
	webEnabled := cfg.WebEnabled
	if webEnabled {
		websrv, err := web.New(st, eng, reg, cfg, version)
		if err != nil {
			return fmt.Errorf("init web ui: %w", err)
		}
		if err := websrv.SeedDefaultUser(context.Background()); err != nil {
			return fmt.Errorf("seed default user: %w", err)
		}
		_ = st.PurgeExpiredSessions(context.Background())

		root := http.NewServeMux()
		root.Handle("/api/", apiH)
		root.Handle("/healthz", apiH)
		root.Handle("/version", apiH)
		root.Handle("/", websrv.Routes())
		handler = root
	}

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Banner + effective config.
	color := isTTY(os.Stderr)
	fmt.Fprint(os.Stderr, brand.Banner(version, color))
	slog.Info("config", slogArgs(cfg.Redact())...)
	slog.Info("skills loaded", "count", len(reg.List()), "dir", skillsDir)
	if webEnabled {
		slog.Info("web ui enabled", "url", "http://"+cfg.Addr+"/", "cookie_secure", cfg.CookieSecure)
		if n, _ := st.CountUsers(context.Background()); n > 0 && cfg.ForcePasswordChange {
			slog.Warn("default operator seeded if first run; it must change its password on first login",
				"user", cfg.DefaultUser)
		}
	} else {
		slog.Info("web ui disabled (HUITZ_WEB_ENABLED=0); JSON API only")
	}
	if !cfg.AllowToolExec {
		slog.Warn("tool execution is DISABLED (safe default); set HUITZ_ALLOW_TOOL_EXEC=1 to enable real tool runs")
	}
	if cfg.ExecMode == "session" {
		slog.Info("exec mode: session (commands share one persistent shell per task; state carries across them)")
	}
	if cfg.EgressProxy && cfg.AllowToolExec {
		slog.Info("egress proxy enabled: tool HTTP(S) traffic is scope-enforced and recorded as evidence",
			"ca", eng.CA.CertPath())
	} else if cfg.EgressProxy {
		slog.Info("egress proxy configured but idle until tool execution is enabled (HUITZ_ALLOW_TOOL_EXEC=1)")
	}
	if cfg.OOBEnabled && !cfg.AllowToolExec {
		slog.Warn("OOB webhook enabled but tool execution is disabled; the agent cannot send payloads until HUITZ_ALLOW_TOOL_EXEC=1")
	}
	if generated {
		fmt.Fprintf(os.Stderr, "\n  Setup token (use as 'Authorization: Bearer <token>'):\n    %s\n\n", cfg.APIToken)
	}
	slog.Info("listening", "addr", cfg.Addr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	if oobSrv != nil {
		slog.Warn("OOB interaction webhook ENABLED: an UNAUTHENTICATED listener reachable by targets",
			"addr", cfg.OOBAddr, "public_url", eng.OOB.PublicURL())
		go func() {
			if err := oobSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		slog.Info("shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if oobSrv != nil {
			_ = oobSrv.Shutdown(shutCtx)
		}
		if eng.Sessions != nil {
			eng.Sessions.CloseAll()
		}
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return filepath.Clean(v)
	}
	return def
}

func slogArgs(r config.Redacted) []any {
	return []any{
		"addr", r.Addr, "db", r.DBPath, "data_dir", r.DataDir,
		"api_token", r.APIToken, "llm_provider", r.LLMProvider,
		"llm_model", r.LLMModel, "llm_key", r.LLMKey, "allow_tool_exec", r.AllowToolExec,
	}
}

// isTTY reports whether f is a terminal (best-effort; false disables color).
func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
