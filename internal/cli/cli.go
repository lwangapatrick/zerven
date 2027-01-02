package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/httpx"
	"github.com/lwangapatrick/zerven/v2/internal/ingress"
	"github.com/lwangapatrick/zerven/v2/internal/nginx"
	"github.com/lwangapatrick/zerven/v2/internal/probe"
	"github.com/lwangapatrick/zerven/v2/internal/scaffold"
	"github.com/lwangapatrick/zerven/v2/internal/server"
	"github.com/lwangapatrick/zerven/v2/internal/static"
	"github.com/lwangapatrick/zerven/v2/internal/tlsutil"
	"github.com/lwangapatrick/zerven/v2/internal/version"
)

func printUsage(fset *flag.FlagSet) {
	fmt.Fprintf(os.Stderr, `zerven v%s — Zero-Dependency, Zero-OS (FROM scratch) Static & SPA Server (%s/%s)

USAGE:
  zerven [flags] [directory]

EXAMPLES:
  # 1. Serve a static site or Vite/React SPA
  zerven ./dist -spa -port 3000
  zerven ./docs -list -port 9000

  # 2. Build-time sidecar pre-compression (.gz + .br/.zst when node:zlib is present)
  zerven -precompress ./dist

  # 3. Build-Once-Deploy-Anywhere RAM-only runtime ENV injection (works on read-only FROM scratch!)
  PUBLIC_API_URL=https://api.example.com zerven ./dist -spa -env-prefix PUBLIC_

  # 4. Per-IP rate limiting + RE2 regex rewrites + multi-backend load balancing
  zerven ./dist -spa -rate 20 -burst 40 \
    -rewrite '^/legacy/(.*)$=/app/$1:301' \
    -proxy '/api/=http://127.0.0.1:8001,http://127.0.0.1:8002' -lb-strategy least-conn

  # 5. Self-contained Docker HEALTHCHECK inside FROM scratch (no curl/wget needed!)
  zerven -probe http://127.0.0.1:8080/healthz

  # 6. Scaffold a 0-CVE FROM scratch Dockerfile + zerven.json in any frontend repo
  zerven init

  # 7. Trust local Root CA once so 'zerven -https' opens with a green padlock & zero warnings
  zerven trust

  # 8. Convert an existing nginx.conf -> zerven.json, validate & generate systemd service
  zerven from-nginx /etc/nginx/sites-enabled/app.conf -out /etc/zerven/zerven.json
  zerven validate -strict -config /etc/zerven/zerven.json
  zerven service -config /etc/zerven/zerven.json -addr :443

  # 9. Generate a salted PBKDF2-SHA256 HTTP Basic Auth credential for staging / admin routes
  ZERVEN_PASSWORD='my-secret-password' zerven hash-password admin

FLAGS:
`, version.Version, runtime.GOOS, runtime.GOARCH)
	fset.PrintDefaults()
}

// Run executes the zerven CLI with args (typically os.Args[1:]) and returns an exit code.
func Run(args []string) int {
	fset := flag.NewFlagSet("zerven", flag.ExitOnError)
	fset.Usage = func() { printUsage(fset) }

	var bound config.BoundServerFlags
	config.RegisterServerFlags(fset, &bound)

	configFlag := fset.String("config", "", "Read server settings from a JSON file (explicit flags take precedence)")
	portFlag := fset.Int("port", 8080, "TCP port to listen on (ignored if -addr is set)")
	addrFlag := fset.String("addr", "", "Explicit bind address, e.g. 127.0.0.1:8080 or :8080")

	precompressFlag := fset.String("precompress", "", "Pre-compress eligible text assets (>= 1 KB) in directory and exit")
	probeFlag := fset.String("probe", "", "Run HTTP healthcheck probe against URL (e.g. http://127.0.0.1:8080/healthz) and exit 0/1")
	initFlag := fset.String("init", "", "Scaffold a 0-CVE FROM scratch Dockerfile, .dockerignore & zerven.json in directory (or run: zerven init)")
	forceFlag := fset.Bool("force", false, "Overwrite existing files when running zerven init / -init")
	trustFlag := fset.Bool("trust", false, "Install local ~/.zerven Root CA into OS/browser trust store (or run: zerven trust)")
	untrustFlag := fset.Bool("untrust", false, "Remove local ~/.zerven Root CA from OS/browser trust store and delete CA files (or run: zerven untrust)")
	validateFlag := fset.Bool("validate", false, "Validate configuration, routes, virtual hosts & TLS certs and exit 0/1 (or run: zerven validate)")
	serviceFlag := fset.Bool("service", false, "Print a hardened non-root Linux systemd unit file and exit (or run: zerven service)")
	socketFlag := fset.Bool("socket", false, "With -service: emit companion systemd .socket + zero-capability socket-activated .service units")
	fromNginxFlag := fset.Bool("from-nginx", false, "Audit & convert nginx.conf file(s) into zerven.json (or run: zerven from-nginx)")
	strictFlag := fset.Bool("strict", false, "Fail 'zerven from-nginx' on manual-review items (exit 2) or 'zerven validate' on security warnings (exit 1)")
	hashPasswordFlag := fset.String("hash-password", "", "Generate PBKDF2-SHA256 (600k iter) basic-auth hash for username (reads stdin or ZERVEN_PASSWORD)")
	outFlag := fset.String("out", "", "Optional output file path for 'zerven service' or 'zerven from-nginx'")
	versionFlag := fset.Bool("version", false, "Print version and Go toolchain info")

	rawArgs := append([]string(nil), args...)
	if len(rawArgs) > 0 {
		switch rawArgs[0] {
		case "init":
			rawArgs[0] = "-init"
		case "trust":
			rawArgs[0] = "-trust"
		case "untrust":
			rawArgs[0] = "-untrust"
		case "validate":
			rawArgs[0] = "-validate"
		case "service":
			rawArgs[0] = "-service"
		case "from-nginx":
			rawArgs[0] = "-from-nginx"
		case "hash-password":
			rawArgs[0] = "-hash-password"
		}
	}
	for i, a := range rawArgs {
		if (a == "-probe" || a == "--probe") && (i+1 == len(rawArgs) || strings.HasPrefix(rawArgs[i+1], "-")) {
			rawArgs[i] = "-probe=http://127.0.0.1:8080/healthz"
		}
		if (a == "-init" || a == "--init") && (i+1 == len(rawArgs) || strings.HasPrefix(rawArgs[i+1], "-")) {
			rawArgs[i] = "-init=."
		}
	}
	_ = fset.Parse(config.ReorderArgsForStdlibFlag(rawArgs))

	if *versionFlag {
		fmt.Printf("zerven v%s (%s %s/%s, zero-deps stdlib)\n", version.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	}

	if *hashPasswordFlag != "" {
		userPart := strings.TrimSpace(*hashPasswordFlag)
		if strings.Contains(userPart, ":") {
			log.Printf("hash-password failed: passing 'user:password' on the command line is not permitted (exposes secrets in process list/history); pass only <username> and provide password via stdin prompt or ZERVEN_PASSWORD")
			return 1
		}
		passPart := os.Getenv("ZERVEN_PASSWORD")
		if passPart == "" {
			fmt.Fprintf(os.Stderr, "Enter password for %q: ", userPart)
			sc := bufio.NewScanner(os.Stdin)
			if sc.Scan() {
				passPart = strings.TrimRight(sc.Text(), "\r\n")
			}
			fmt.Fprintln(os.Stderr)
		}
		hashed, err := ingress.HashBasicAuthPassword(userPart, passPart)
		if err != nil {
			log.Printf("hash-password failed: %v", err)
			return 1
		}
		fmt.Println(hashed)
		return 0
	}

	if *fromNginxFlag {
		if fset.NArg() == 0 {
			log.Printf("usage: zerven from-nginx [-strict] [-out zerven.json] <nginx.conf> [more.conf...]")
			return 1
		}
		res, err := nginx.ConvertNginxFiles(fset.Args())
		if err != nil {
			log.Printf("from-nginx failed: %v", err)
			return 1
		}
		res.WriteReport(os.Stderr)
		if *strictFlag && res.ManualReviewCount > 0 {
			fmt.Fprintf(os.Stderr, "  ! strict mode failed (%d manual-review item(s)); no output file written\n", res.ManualReviewCount)
			return 2
		}
		if strings.TrimSpace(*outFlag) != "" {
			if err := os.WriteFile(*outFlag, res.JSONBytes, 0o644); err != nil {
				log.Printf("write %q: %v", *outFlag, err)
				return 1
			}
			fmt.Fprintf(os.Stderr, "  + wrote %s (run: zerven validate -config %s)\n", *outFlag, *outFlag)
		} else {
			_, _ = io.Copy(os.Stdout, strings.NewReader(string(res.JSONBytes)))
		}
		return 0
	}

	if *trustFlag {
		res, err := tlsutil.RunTrustLocalCA()
		if err != nil {
			log.Printf("trust failed: %v", err)
			return 1
		}
		fmt.Printf("zerven trust: installed %q\n", res.CommonName)
		fmt.Printf("  + CA certificate: %s\n", res.CACertPath)
		for _, n := range res.StoreNotes {
			fmt.Printf("  + trusted store:  %s\n", n)
		}
		fmt.Println("All future 'zerven ... -https' sessions will open with a trusted padlock and zero browser warnings.")
		return 0
	}

	if *untrustFlag {
		res, err := tlsutil.RunUntrustLocalCA()
		if err != nil {
			log.Printf("untrust failed: %v", err)
			return 1
		}
		fmt.Printf("zerven untrust: removed %q (%s)\n", res.CommonName, res.CACertPath)
		return 0
	}

	if *initFlag != "" {
		res, err := scaffold.RunInit(*initFlag, *forceFlag)
		if err != nil {
			log.Printf("init failed: %v", err)
			return 1
		}
		fmt.Printf("zerven init: detected %s (output=%q spa=%v env-prefix=%q)\n",
			res.Framework, res.OutputDir, res.SPAMode, res.EnvPrefix)
		for _, c := range res.Created {
			fmt.Printf("  + created %s\n", c)
		}
		for _, s := range res.Skipped {
			fmt.Printf("  ~ skipped %s (already exists; pass -force to overwrite)\n", s)
		}
		fmt.Println("Next: docker build -t my-app . && docker run --rm --read-only -p 8080:8080 my-app")
		return 0
	}

	if *probeFlag != "" {
		if err := probe.RunHealthProbe(*probeFlag, 3*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}

	if *precompressFlag != "" {
		st, err := static.PrecompressTree(*precompressFlag)
		if err != nil {
			log.Printf("precompress failed: %v", err)
			return 1
		}
		fmt.Printf("zerven precompressed %d asset(s) under %s (raw=%d B -> .gz=%d [%d], .br=[%d], .zst=[%d])\n",
			st.FilesProcessed, *precompressFlag, st.RawBytes, st.GzipBytes, st.GzipCreated, st.BrotliCreated, st.ZstdCreated)
		return 0
	}

	cliExplicit := make(map[string]bool)
	fset.Visit(func(fl *flag.Flag) { cliExplicit[fl.Name] = true })
	baseCfg := config.FinalizeBoundFlags(&bound, cliExplicit)
	if fset.NArg() > 0 {
		baseCfg.RootDir = fset.Arg(0)
		cliExplicit["root"] = true
	}

	listenAddr := httpx.ResolveListenAddr(*addrFlag, *portFlag)

	buildConfigFromFlagsAndFile := func() (config.Config, error) {
		c := baseCfg
		if *configFlag != "" {
			if err := config.ApplyConfigFile(*configFlag, fset, &c); err != nil {
				return config.Config{}, fmt.Errorf("config %q: %w", *configFlag, err)
			}
		}
		return config.AnchorConfigPaths(c, *configFlag, cliExplicit), nil
	}

	if *serviceFlag {
		exePath, _ := os.Executable()
		svcCfg, svcErr := buildConfigFromFlagsAndFile()
		if svcErr != nil {
			log.Printf("service failed: %v", svcErr)
			return 1
		}
		tlsFiles, rootDirs := config.CollectConfigTLSAndRootPaths(svcCfg, *configFlag)
		unitName := "zerven"
		if trimmedOut := strings.TrimSpace(*outFlag); trimmedOut != "" {
			base := filepath.Base(trimmedOut)
			base = strings.TrimSuffix(base, ".service")
			base = strings.TrimSuffix(base, ".socket")
			if base != "" && base != "." {
				unitName = base
			}
		}
		svcOpts := scaffold.ServiceOptions{
			BinaryPath:       exePath,
			ConfigPath:       *configFlag,
			ListenAddr:       listenAddr,
			HTTPRedirectAddr: svcCfg.HTTPRedirectAddr,
			ACMEWebroot:      svcCfg.ACMEWebroot,
			SocketActivated:  *socketFlag,
			UnitName:         unitName,
			TLSFiles:         tlsFiles,
			RootDirs:         rootDirs,
		}
		unit := scaffold.GenerateSystemdUnit(svcOpts)
		if *socketFlag {
			sockUnit := scaffold.GenerateSystemdSocketUnit(svcOpts)
			if trimmedOut := strings.TrimSpace(*outFlag); trimmedOut != "" {
				svcPath := trimmedOut
				if strings.HasSuffix(svcPath, ".socket") {
					svcPath = strings.TrimSuffix(svcPath, ".socket") + ".service"
				}
				sockPath := strings.TrimSuffix(svcPath, ".service") + ".socket"
				if err := os.WriteFile(sockPath, []byte(sockUnit), 0o644); err != nil {
					log.Printf("write systemd socket unit %q: %v", sockPath, err)
					return 1
				}
				if err := os.WriteFile(svcPath, []byte(unit), 0o644); err != nil {
					log.Printf("write systemd unit %q: %v", svcPath, err)
					return 1
				}
				fmt.Printf("zerven service: wrote socket-activated systemd units to %s and %s\n", sockPath, svcPath)
				return 0
			}
			fmt.Printf("# --- %s.socket ---\n%s\n# --- %s.service ---\n%s", unitName, sockUnit, unitName, unit)
			return 0
		}
		if strings.TrimSpace(*outFlag) != "" {
			if err := os.WriteFile(*outFlag, []byte(unit), 0o644); err != nil {
				log.Printf("write systemd unit %q: %v", *outFlag, err)
				return 1
			}
			fmt.Printf("zerven service: wrote hardened systemd unit to %s\n", *outFlag)
			return 0
		}
		fmt.Print(unit)
		return 0
	}

	cfg, err := buildConfigFromFlagsAndFile()
	if err != nil {
		if *validateFlag {
			fmt.Fprintf(os.Stderr, "zerven validate failed: %v\n", err)
			return 1
		}
		log.Printf("%v", err)
		return 1
	}

	if *validateFlag {
		var warnings []string
		var vErr error
		if *strictFlag {
			warnings, vErr = config.ValidateConfigStrict(cfg)
		} else {
			warnings, vErr = config.InspectConfig(cfg)
		}
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "  warning: %s\n", w)
		}
		if vErr != nil {
			if errors.Is(vErr, fs.ErrPermission) {
				fmt.Fprintf(os.Stderr, "zerven validate failed: %v (hint: file requires elevated read permissions, e.g. root-owned TLS key — try running with sudo)\n", vErr)
			} else {
				fmt.Fprintf(os.Stderr, "zerven validate failed: %v\n", vErr)
			}
			return 1
		}
		src := *configFlag
		if src == "" {
			src = "CLI flags"
		}
		fmt.Printf("zerven validate: configuration (%s) is valid (sites=%d pools=%d rewrites=%d warnings=%d)\n",
			src, len(cfg.Sites), len(cfg.ProxyRules), len(cfg.RewriteSpecs), len(warnings))
		return 0
	}

	rr, certSel, err := server.NewReloadableRuntime(cfg, tlsutil.DefaultTLSReloadCheckInterval)
	if err != nil {
		log.Printf("startup error: %v", err)
		return 1
	}
	defer rr.Close()

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           rr,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	scheme := "http"
	useCertSelector := certSel != nil
	var ephemeralInfo *tlsutil.EphemeralCertInfo
	if useCertSelector {
		scheme = "https"
		srv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: rr.GetCertificate,
		}
	} else if cfg.HTTPS {
		var siteHosts []string
		for k := range cfg.Sites {
			siteHosts = append(siteHosts, k)
		}
		issuer, tlsCfg, certInfo, tlsErr := tlsutil.NewEphemeralCAIssuer(siteHosts...)
		if tlsErr != nil {
			log.Printf("ephemeral https setup failed: %v", tlsErr)
			return 1
		}
		rr.SetEphemeralIssuer(issuer)
		scheme = "https"
		srv.TLSConfig = tlsCfg
		ephemeralInfo = &certInfo
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sdNotifier := ConsumeSystemdNotifier()

	if hupCh := notifyReloadSignal(); hupCh != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hupCh:
					sdNotifier.NotifyReloading("Reloading zerven configuration")
					nextCfg, loadErr := buildConfigFromFlagsAndFile()
					if loadErr != nil {
						log.Printf("reload rejected (keeping active config): %v", loadErr)
						sdNotifier.NotifyReady("Serving (previous reload rejected)")
						continue
					}
					if reloadErr := rr.Reload(nextCfg); reloadErr != nil {
						log.Printf("reload rejected (keeping active config): %v", reloadErr)
						sdNotifier.NotifyReady("Serving (previous reload rejected)")
						continue
					}
					log.Printf("reloaded configuration (sites=%d pools=%d rewrites=%d)",
						len(nextCfg.Sites), len(nextCfg.ProxyRules), len(nextCfg.RewriteSpecs))
					sdNotifier.NotifyReady(fmt.Sprintf("Serving (sites=%d pools=%d)", len(nextCfg.Sites), len(nextCfg.ProxyRules)))
				}
			}
		}()
	}

	displayAddr := listenAddr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "localhost" + displayAddr
	}
	absRoot := cfg.RootDir
	if absRoot != "" {
		absRoot, _ = filepath.Abs(cfg.RootDir)
	} else if len(cfg.Sites) > 0 {
		absRoot = fmt.Sprintf("[%d virtual hosts]", len(cfg.Sites))
	}

	inheritedPool, sdErr := ConsumeSystemdListeners()
	if sdErr != nil {
		log.Printf("systemd socket activation error: %v", sdErr)
		return 1
	}
	defer inheritedPool.CloseUnused()

	primaryLn, primaryInherited, lnErr := inheritedPool.AcquireTCP(listenAddr, "https", "http", "primary")
	if lnErr != nil {
		log.Printf("listen failed: %v", lnErr)
		return 1
	}

	effectivePrimaryAddr := listenAddr
	if primaryLn.Addr() != nil {
		effectivePrimaryAddr = primaryLn.Addr().String()
	}

	var redirectSrv *http.Server
	var redirectLn net.Listener
	var redirectInherited bool
	if redirAddr := rr.HTTPRedirectAddr(); redirAddr != "" {
		var rErr error
		redirectLn, redirectInherited, rErr = inheritedPool.AcquireTCP(redirAddr, "http-redirect", "redirect")
		if rErr != nil {
			_ = primaryLn.Close()
			log.Printf("http-redirect-addr listen failed (%s): %v", redirAddr, rErr)
			return 1
		}
		redirectSrv = &http.Server{
			Addr:              redirAddr,
			Handler:           rr.NewHTTPRedirectHandler(effectivePrimaryAddr),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
	}
	inheritedPool.CloseUnused()

	sdNotifier.NotifyReady(fmt.Sprintf("Serving %s://%s (sites=%d pools=%d)", scheme, displayAddr, len(cfg.Sites), len(cfg.ProxyRules)))
	sdNotifier.StartWatchdog(ctx)

	errCh := make(chan error, 2)
	if redirectSrv != nil {
		go func() {
			log.Printf("companion HTTP->HTTPS 308 redirect & ACME HTTP-01 listener active on http://%s -> https (%s, acme-webroot=%q, systemd-fd=%v)",
				redirectLn.Addr().String(), effectivePrimaryAddr, cfg.ACMEWebroot, redirectInherited)
			if rServeErr := redirectSrv.Serve(redirectLn); rServeErr != nil && !errors.Is(rServeErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http-redirect listener: %w", rServeErr)
			}
		}()
	}

	go func() {
		log.Printf("zerven v%s serving %s on %s://%s (spa=%v sites=%d watch=%v rate=%.1f/s rewrites=%d pools=%d env=%q systemd-fd=%v)",
			version.Version, absRoot, scheme, displayAddr, cfg.SPAMode, len(cfg.Sites), cfg.Watch, cfg.RatePerSec, len(cfg.RewriteSpecs), len(cfg.ProxyRules), cfg.EnvPrefix, primaryInherited)
		if ephemeralInfo != nil {
			portPart := ""
			if idx := strings.LastIndex(listenAddr, ":"); idx >= 0 {
				portPart = listenAddr[idx:]
			}
			var lanURLs []string
			for _, ip := range ephemeralInfo.LANIPs {
				lanURLs = append(lanURLs, "https://"+ip+portPart)
			}
			if ephemeralInfo.CAPersisted {
				log.Printf("ephemeral ECDSA P-256 cert in RAM signed by %s (sha256=%s... lan=%v; run 'zerven trust' once for browser padlock)",
					ephemeralInfo.CACertPath, ephemeralInfo.FingerprintSHA256, lanURLs)
			} else {
				log.Printf("ephemeral ECDSA P-256 cert in RAM (sha256=%s... lan=%v)", ephemeralInfo.FingerprintSHA256, lanURLs)
			}
		}
		var serveErr error
		if useCertSelector || cfg.HTTPS {
			serveErr = srv.ServeTLS(tlsutil.WrapPlainHTTPRedirectListener(primaryLn, rr.AllowsTLSRedirectHost), "", "")
		} else {
			serveErr = srv.Serve(primaryLn)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()

	select {
	case serveErr := <-errCh:
		log.Printf("listen failed: %v", serveErr)
		if redirectSrv != nil {
			_ = redirectSrv.Close()
		}
		_ = srv.Close()
		return 1
	case <-ctx.Done():
	}

	stop()
	sdNotifier.NotifyStopping("Draining active HTTP connections")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if redirectSrv != nil {
		_ = redirectSrv.Shutdown(shutdownCtx)
	}
	_ = srv.Shutdown(shutdownCtx)
	return 0
}
