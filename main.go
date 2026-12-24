package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tiankongzhise/vw-prune/internal/config"
	"github.com/tiankongzhise/vw-prune/internal/cred"
	"github.com/tiankongzhise/vw-prune/internal/vault"
	"github.com/tiankongzhise/vw-prune/internal/webui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet("vw-prune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		webMode        = fs.Bool("web", false, "start the embedded local WebUI server")
		listFolders    = fs.Bool("list-folders", false, "list decrypted personal folders with direct item counts (read-only)")
		listenAddr     = fs.String("listen", "127.0.0.1:0", "listen address for WebUI (default 127.0.0.1:0)")
		allowRemoteWeb = fs.Bool("allow-remote-web", false, "allow binding WebUI to a non-loopback address (dangerous)")
		openBrowser    = fs.Bool("open-browser", false, "open the WebUI URL in the default browser automatically after startup")
		envFile        = fs.String("env-file", ".env", "path to .env configuration file")
		target         = fs.String("target", "", "target folder path prefix (includes target + '/' subfolders)")
		regexPattern   = fs.String("regex", "", "regex pattern matched against decrypted folder paths")
		includeDeleted = fs.Bool("include-deleted", false, "include items already in trash (deletedDate != null)")
		hard           = fs.Bool("hard", false, "hard delete permanently instead of soft-deleting to trash")
		confirm        = fs.Bool("confirm", false, "execute deletion directly (skips dry-run-only and interactive YES prompt)")
		dryRun         = fs.Bool("dry-run", true, "dry-run only (default true); set --dry-run=false to be prompted for YES")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *webMode {
		if *target != "" || *regexPattern != "" || *listFolders {
			return errors.New("do not pass --target, --regex or --list-folders with --web; use the folder browser in the page")
		}
		return runWeb(ctx, *listenAddr, *allowRemoteWeb, *openBrowser, *envFile, stdout)
	}
	if *openBrowser {
		return errors.New("--open-browser can only be used together with --web")
	}
	if *listFolders {
		if *target != "" || *regexPattern != "" || *confirm {
			return errors.New("--list-folders is read-only and cannot be combined with --target, --regex or --confirm")
		}
		session := &vaultSession{envPath: *envFile}
		defer session.close()
		return runListFolders(ctx, session, stdout)
	}

	if *target != "" && *regexPattern != "" {
		return errors.New("use either --target or --regex, not both")
	}
	matchOpts := vault.MatchOptions{Target: *target, Mode: "prefix", IncludeDeleted: *includeDeleted}
	if *regexPattern != "" {
		matchOpts.Target = *regexPattern
		matchOpts.Mode = "regex"
	}
	if strings.TrimSpace(matchOpts.Target) == "" {
		return errors.New("a target is required in CLI mode: pass --target <folderPath> or --regex <pattern> (or use --web)")
	}
	session := &vaultSession{envPath: *envFile}
	defer session.close()
	return runCLI(ctx, session, matchOpts, *hard, *confirm, *dryRun, stdout, stdin)
}

// vaultSession lazily loads .env + Windows credentials into memory only and
// caches the decrypted vault snapshot between previews.
type vaultSession struct {
	envPath  string
	readCred func(target string) (string, []byte, error)

	mu       sync.Mutex
	cfg      *config.Config
	email    string
	password string
	credOK   bool
	dv       *vault.DecryptedVault
	client   *vault.Client
}

func (s *vaultSession) readGeneric(target string) (string, []byte, error) {
	if s.readCred != nil {
		return s.readCred(target)
	}
	return cred.ReadGeneric(target)
}

func (s *vaultSession) ensureSecretsLoaded() error {
	cfg, err := config.Load(s.envPath)
	if err != nil {
		return err
	}
	s.cfg = cfg
	username, secretBytes, err := s.readGeneric(cfg.TargetName)
	if err != nil {
		s.credOK = false
		return fmt.Errorf("read Windows credential for target_name failed: %w", err)
	}
	if strings.TrimSpace(username) == "" {
		clear(secretBytes)
		s.credOK = false
		return errors.New("credential username (email) is empty")
	}
	s.email = strings.TrimSpace(username)
	s.password = string(secretBytes)
	clear(secretBytes)
	s.credOK = true
	return nil
}

func (s *vaultSession) status(ctx context.Context) webui.StatusResponse {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := webui.StatusResponse{}
	cfg, err := config.Load(s.envPath)
	if err != nil {
		st.Message = "读取 .env 失败，请确认在工作目录下存在有效的 .env 文件。"
		return st
	}
	st.EnvLoaded = true
	st.Host = cfg.Host

	if s.credOK && s.email != "" && s.password != "" {
		st.CredentialFound = true
		st.MaskedEmail = cred.MaskEmail(s.email)
		st.Message = "凭据已在内存中就绪（来自 Windows 凭据管理器，未回显明文）。"
		return st
	}

	// Probe credential store without caching failure permanently.
	username, secretBytes, credErr := s.readGeneric(cfg.TargetName)
	if credErr != nil || username == "" || len(secretBytes) == 0 {
		clear(secretBytes)
		st.CredentialFound = false
		st.Message = "未能在 Windows 凭据管理器读取 target_name 对应的通用凭据，请用 cmdkey 创建或检查 .env 中的 target_name。"
		return st
	}
	s.cfg = cfg
	s.email = strings.TrimSpace(username)
	s.password = string(secretBytes)
	clear(secretBytes)
	s.credOK = true
	st.CredentialFound = true
	st.MaskedEmail = cred.MaskEmail(s.email)
	st.Message = "凭据已就绪。"
	return st
}

// connect performs OAuth token fetch on a new API client. Caller holds s.mu.
func (s *vaultSession) connect(ctx context.Context) (*vault.Client, error) {
	if s.cfg == nil || !s.credOK || s.email == "" || s.password == "" {
		if err := s.ensureSecretsLoaded(); err != nil {
			return nil, err
		}
	}
	if s.client == nil {
		s.client = vault.NewClient(s.cfg.Host, nil)
	}
	if _, err := s.client.EnsureToken(ctx, s.cfg.GrantType, s.cfg.Scope, s.cfg.ClientID, s.cfg.ClientSecret); err != nil {
		return nil, err
	}
	return s.client, nil
}

func (s *vaultSession) syncFresh(ctx context.Context) (*vault.DecryptedVault, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	client, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	dv, err := vault.OpenVault(ctx, client, s.email, s.password)
	if err != nil {
		return nil, err
	}
	if s.dv != nil {
		s.dv.Clear()
	}
	s.dv = dv
	return dv, nil
}

// freshExecutor obtains a fresh OAuth token right before write operations.
func (s *vaultSession) freshExecutor(ctx context.Context) (*vault.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connect(ctx)
}

func (s *vaultSession) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dv != nil {
		s.dv.Clear()
		s.dv = nil
	}
	s.password = ""
	s.credOK = false
	s.email = ""
}

func runListFolders(ctx context.Context, session *vaultSession, stdout io.Writer) error {
	dv, err := session.syncFresh(ctx)
	if err != nil {
		return err
	}
	cat, err := vault.BuildFolderCatalog(dv)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "=== 个人文件夹列表（共 %d 个，只读视图，未发起任何删除）===\n", cat.FolderCount)
	for _, f := range cat.Folders {
		fmt.Fprintf(stdout, "  - %s  （本级直接条目: %d）\n", f.Name, f.CipherCount)
	}
	fmt.Fprintf(stdout, "\n合计：文件夹内可读非回收站条目 %d 个；未归档可读条目 %d 个；回收站中条目 %d 个（默认不计入）。\n",
		cat.TotalReadableCipherCount, cat.UnfiledCipherCount, cat.TrashFilteredCount)
	if cat.SkippedOrgCount > 0 || cat.SkippedUnreadableCount > 0 {
		fmt.Fprintf(stdout, "已跳过名称无法解密的条目：组织条目 %d 个，其他不可读条目 %d 个。\n", cat.SkippedOrgCount, cat.SkippedUnreadableCount)
	}
	fmt.Fprintln(stdout, "提示：将上面的文件夹路径作为 --target 传入即可生成级联 Dry-Run 预览，例如：./vw-prune --target \"路径\"")
	return nil
}

func runCLI(ctx context.Context, session *vaultSession, opts vault.MatchOptions, hard, confirm, dryRun bool, stdout io.Writer, stdin io.Reader) error {
	dv, err := session.syncFresh(ctx)
	if err != nil {
		return err
	}
	plan, err := vault.BuildPlan(dv, opts)
	if err != nil {
		return err
	}
	defer plan.Clear()

	modeDesc := "软删除（移入回收站）"
	if hard {
		modeDesc = "彻底硬删除（永久删除，不可恢复）"
	}
	fmt.Fprintf(stdout, "=== Dry-Run 预览（目标: %s, 模式: %s）===\n", opts.Target, opts.Mode)
	fmt.Fprintf(stdout, "匹配文件夹 (%d 个)：\n", len(plan.Folders))
	for _, f := range plan.Folders {
		fmt.Fprintf(stdout, "  - %s\n", f.Name)
	}
	fmt.Fprintf(stdout, "待删除条目总数: %d（删除方式：%s）\n", len(plan.Ciphers), modeDesc)
	for _, c := range plan.Ciphers {
		trashTag := ""
		if c.Deleted {
			trashTag = " [回收站中]"
		}
		fmt.Fprintf(stdout, "  - %s  (所属: %s)%s\n", c.Name, c.FolderPath, trashTag)
	}
	if plan.FilteredTrashCount > 0 {
		fmt.Fprintf(stdout, "已过滤回收站条目: %d 个\n", plan.FilteredTrashCount)
	}
	if plan.SkippedOrgCount > 0 {
		fmt.Fprintf(stdout, "已跳过无法解密的组织条目: %d 个\n", plan.SkippedOrgCount)
	}
	if plan.SkippedUnreadableCnt > 0 {
		fmt.Fprintf(stdout, "已跳过无法解密名称的个人条目: %d 个\n", plan.SkippedUnreadableCnt)
	}

	shouldExecute := false
	switch {
	case confirm:
		shouldExecute = true
	case !dryRun:
		fmt.Fprint(stdout, "\n即将执行真实删除！请在终端输入精确的大写 YES 后回车确认（任意其他输入取消）：")
		reader := bufio.NewReader(stdin)
		line, readErr := reader.ReadString('\n')
		answer := strings.TrimRight(line, "\r\n")
		if readErr != nil && line == "" {
			fmt.Fprintln(stdout, "\n未读到输入，已取消。")
			return nil
		}
		if answer == "YES" {
			shouldExecute = true
		} else {
			fmt.Fprintln(stdout, "输入不匹配 YES，已取消，未执行任何删除。")
			return nil
		}
	default:
		fmt.Fprintln(stdout, "\n当前为 Dry-Run 只读预览，未发起任何删除请求。如需真实执行，请显式加 --confirm（或加 --dry-run=false 后输入 YES）。")
		return nil
	}

	if shouldExecute {
		client, err := session.freshExecutor(ctx)
		if err != nil {
			return err
		}
		res, err := vault.ExecutePlan(ctx, client, plan, hard, func(stage string, done, total int) {
			if stage == "ciphers" {
				fmt.Fprintf(stdout, "已删除条目进度: %d/%d\n", done, total)
			}
		})
		if res != nil {
			fmt.Fprintf(stdout, "执行统计：已删条目 %d 个，已删文件夹 %d 个，提前中止=%v\n", res.CiphersDeleted, res.FoldersDeleted, res.StoppedEarly)
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, "删除操作全部完成。")
	}
	return nil
}

func runWeb(ctx context.Context, listenAddr string, allowRemoteWeb bool, openBrowser bool, envPath string, stdout io.Writer) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid --listen address: %w", err)
	}
	isLoopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoopback = true
	}
	if !isLoopback {
		if !allowRemoteWeb {
			return errors.New("refusing to bind non-loopback address: WebUI is designed for local use on 127.0.0.1 (pass --allow-remote-web explicitly to override at your own risk)")
		}
		fmt.Fprintln(os.Stderr, "WARNING: binding WebUI to a non-loopback interface; anyone able to reach this port with the session token could trigger deletions.")
	}

	session := &vaultSession{envPath: envPath}
	defer session.close()

	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()

	deps := webui.Dependencies{
		StatusFunc: func(ctx context.Context) webui.StatusResponse {
			return session.status(ctx)
		},
		FoldersFunc: func(ctx context.Context) (*vault.FolderCatalog, error) {
			dv, err := session.syncFresh(ctx)
			if err != nil {
				return nil, err
			}
			return vault.BuildFolderCatalog(dv)
		},
		PreviewFunc: func(ctx context.Context, req webui.PreviewRequest) (*vault.DeletePlan, error) {
			dv, err := session.syncFresh(ctx)
			if err != nil {
				return nil, err
			}
			return vault.BuildPlan(dv, vault.MatchOptions{
				Target:         req.Target,
				Mode:           req.Mode,
				IncludeDeleted: req.IncludeDeleted,
			})
		},
		ExecuteFunc: func(ctx context.Context, plan *vault.DeletePlan, hard bool) (*vault.ExecResult, error) {
			client, err := session.freshExecutor(ctx)
			if err != nil {
				return nil, err
			}
			return vault.ExecutePlan(ctx, client, plan, hard, nil)
		},
		ShutdownFunc: func() {
			// Clear decrypted keys and master password from memory immediately,
			// then cancel the server context to trigger graceful HTTP shutdown.
			session.close()
			cancelSrv()
		},
	}

	ws, err := webui.NewServer("", deps)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s failed: %w", listenAddr, err)
	}

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return err
	}
	displayHost := host
	if displayHost == "" || displayHost == "0.0.0.0" || displayHost == "::" || strings.EqualFold(displayHost, "localhost") {
		displayHost = "127.0.0.1"
	}
	browserURL := fmt.Sprintf("http://%s/#token=%s", net.JoinHostPort(displayHost, port), ws.Token())

	fmt.Fprintln(stdout, "vw-prune WebUI 已启动。")
	fmt.Fprintln(stdout, "请在本机浏览器中打开以下 URL（包含会话令牌，请勿转发或截图分享）：")
	fmt.Fprintf(stdout, "  %s\n", browserURL)
	fmt.Fprintln(stdout, "按 Ctrl+C 或在网页右上角点击「关闭服务」可停止服务并清空内存中的凭据。")

	httpSrv := &http.Server{
		Handler:           ws.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	go func() {
		<-srvCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	if openBrowser {
		go func() {
			// Listener is already bound; give Serve a brief moment to start accepting.
			time.Sleep(120 * time.Millisecond)
			if err := openInBrowser(browserURL); err != nil {
				// Never fail the running server just because auto-open failed; print URL if console exists.
				fmt.Fprintln(os.Stderr, "warning: could not open browser automatically; open the printed URL manually")
			}
		}()
	}

	serveErr := httpSrv.Serve(ln)
	cancelSrv()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	fmt.Fprintln(stdout, "WebUI 已停止。")
	return nil
}
