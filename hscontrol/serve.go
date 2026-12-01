package hscontrol

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/config"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/pkg/profile"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"
)

// ensureUnixSocketIsAbsent clears unix_socket for a new listener. A socket
// another server still answers on is refused, so a second headscale does not
// take the running one's CLI; anything but a socket is never removed.
func (h *Headscale) ensureUnixSocketIsAbsent(ctx context.Context) error {
	fi, err := os.Lstat(h.cfg.UnixSocket)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%w: %q", errSocketNotASocket, h.cfg.UnixSocket)
	}

	dialCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	conn, err := new(net.Dialer).DialContext(dialCtx, "unix", h.cfg.UnixSocket)
	if err == nil {
		_ = conn.Close()

		return fmt.Errorf("%w %q", errSocketInUse, h.cfg.UnixSocket)
	}

	return os.Remove(h.cfg.UnixSocket)
}

// Serve launches the HTTP servers that run Headscale and its API. It shuts
// down gracefully when ctx is cancelled or any of its components fails, and
// returns that component's error.
//
//nolint:gocyclo // complex server startup function
func (h *Headscale) Serve(ctx context.Context) error {
	var err error

	// R3, R11: every start below is followed by its deferred stop, so any
	// return stops what started, in reverse. State closes last.
	defer h.closeState() //nolint:contextcheck // closing bounds its own VACUUM
	defer h.closeOIDC()
	defer h.closeChallenges() //nolint:contextcheck // each delete has its own bounded context

	capver.CanOldCodeBeCleanedUp()

	if profilingEnabled {
		if profilingPath != "" {
			err = os.MkdirAll(profilingPath, os.ModePerm)
			if err != nil {
				return fmt.Errorf("creating profiling directory: %w", err)
			}

			defer profile.Start(profile.ProfilePath(profilingPath), profile.NoShutdownHook).Stop()
		} else {
			defer profile.Start(profile.NoShutdownHook).Stop()
		}
	}

	if dumpConfig {
		out, err := config.Marshal(h.cfg, ".yaml")
		if err != nil {
			return fmt.Errorf("dumping config: %w", err)
		}

		_, _ = os.Stdout.Write(out)
	}

	versionInfo := types.GetVersionInfo()
	log.Info().Str("version", versionInfo.Version).Str("commit", versionInfo.Commit).Msg("starting headscale")
	log.Info().
		Str("minimum_version", capver.TailscaleVersion(capver.MinSupportedCapabilityVersion)).
		Msg("Clients with a lower minimum version will be rejected")

	ctx, cancel := context.WithCancel(ctx)
	errorGroup, ctx := errgroup.WithContext(ctx)

	defer func() {
		cancel()

		_ = errorGroup.Wait()
	}()

	// R2: before anything can call Change. Closing it ends the map
	// sessions; state stays open until they have saved their last state.
	h.mapBatcher = mapper.NewBatcherAndMapper(h.cfg, h.state)
	h.mapBatcher.Start()

	// After the sessions: a tunnel carries them until they end.
	defer h.noiseTunnels.closeAll()
	defer func() {
		drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()

		h.clientStreams.closeAndWait(drainCtx)
	}()
	defer h.mapBatcher.Close()

	if h.cfg.DERP.Server.Enabled {
		defer h.closeDERP()

		// When embedded DERP is enabled we always need a STUN server
		if h.cfg.DERP.Server.STUNAddr == "" {
			return errSTUNAddressNotSet
		}

		stunServer, err := h.DERPServer.ListenSTUN(ctx)
		if err != nil {
			return err
		}

		errorGroup.Go(stunServer.Serve)
	}

	// R3: nodes get a map before any listener binds.
	err = h.loadInitialDERPMap(ctx)
	if err != nil {
		return err
	}

	h.startEphemeralGC()
	defer h.ephemeralGC.Close()

	stopExtraRecords, err := h.startExtraRecords()
	if err != nil {
		return err
	}
	defer stopExtraRecords()

	// Covers the records from the config too.
	h.state.WarnNodesHoldingExtraRecords()

	// The scheduled tasks log, feed the batcher and touch the state: they end
	// before the batcher closes and before Serve returns, on every path, and
	// before the extra records they read.
	var tasks sync.WaitGroup

	defer func() {
		cancel()
		tasks.Wait()
	}()

	tasks.Go(func() { h.scheduledTasks(ctx) })

	// The Huma v1 API mux matches full /api/v1/... paths and is shared by
	// the local unix socket (served without authentication, local trust)
	// and the remote TCP router (served behind the API-key middleware).
	humaMux, _ := apiv1.Handler(apiv1.Backend{
		State:  h.state,
		Change: h.Change,
		Cfg:    h.cfg,
	})

	// The Headscale v2 API. Served behind Basic/Bearer auth on the remote
	// listener, and over the local unix socket (local trust) so the CLI can
	// manage OAuth clients through the same v2 keys handler the Tailscale
	// ecosystem uses.
	humaV2Mux, _ := apiv2.Handler(apiv2.Backend{
		State:     h.state,
		Change:    h.Change,
		Cfg:       h.cfg,
		Connected: h.isConnected,
	})

	socket, err := h.listenSocket(ctx, humaMux, humaV2Mux)
	if err != nil {
		return err
	}

	defer socket.close()

	errorGroup.Go(socket.serve)

	tlsBundle, err := h.getTLSSettings(ctx)
	if err != nil {
		return fmt.Errorf("configuring TLS settings: %w", err)
	}
	defer stopTLS(tlsBundle)

	router := h.createRouter(humaMux, humaV2Mux)

	mainHTTP, err := h.listenMain(ctx, tlsBundle.Config, router)
	if err != nil {
		return err
	}

	defer mainHTTP.close()

	errorGroup.Go(mainHTTP.serve)

	insecureTLS, err := listenInsecureTLS(router)
	if err != nil {
		return err
	}

	defer insecureTLS.close()

	if insecureTLS != nil {
		errorGroup.Go(insecureTLS.serve)
	}

	var acme *httpListener

	if tlsBundle.ACMEServer != nil {
		acme = &httpListener{
			name: "ACME HTTP-01 challenge server",
			srv:  tlsBundle.ACMEServer,
			ln:   tlsBundle.ACMEListener,
		}

		defer acme.close()

		log.Info().Msgf(
			"listening and serving ACME HTTP-01 challenge on: %s",
			tlsBundle.ACMEListener.Addr())
		errorGroup.Go(func() error {
			err := acme.serve()
			if err != nil {
				return fmt.Errorf("ACME HTTP-01 challenge listener: %w", err)
			}

			return nil
		})
	}

	// R4: after the challenge listeners are bound, or certmagic binds the
	// port itself.
	if tlsBundle.Manage != nil {
		err := tlsBundle.Manage(ctx)
		if err != nil {
			return fmt.Errorf("managing TLS certificate: %w", err)
		}
	}

	debug, err := h.listenMetrics(ctx)
	if err != nil {
		return err
	}

	defer debug.close()

	if debug != nil {
		errorGroup.Go(debug.serve)
	}

	stopTailSQL, err := h.startTailSQL(ctx, errorGroup, mainHTTP.srv)
	if err != nil {
		return err
	}
	defer stopTailSQL()

	// R6: dependents start once every listener is bound.
	sdNotify("READY=1")
	h.ready.Store(true)

	// Stop signals belong to the caller, which cancels ctx; SIGHUP reloads.
	sighup := make(chan os.Signal, 1)

	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)

	errorGroup.Go(func() error {
		for {
			select {
			case sig := <-sighup:
				log.Info().
					Str("signal", sig.String()).
					Msg("Received SIGHUP")

				h.reload(tlsBundle)

			case <-ctx.Done():
				log.Info().Str("reason", context.Cause(ctx).Error()).Msg("shutting down gracefully")
				h.ready.Store(false)
				sdNotify("STOPPING=1")

				// The GC and the scheduled tasks call Change and write state;
				// they stop first, before the servers' grace period starts.
				h.ephemeralGC.Close()
				log.Info().Msg("waiting for scheduled tasks")
				tasks.Wait()

				shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
				defer cancel()

				// No new request after this; long polls keep their sessions.
				debug.shutdown(shutdownCtx)
				mainHTTP.shutdown(shutdownCtx)
				insecureTLS.shutdown(shutdownCtx)
				acme.shutdown(shutdownCtx)
				socket.shutdown(shutdownCtx)

				// No new map session after this. Closing the batcher ends the
				// open ones; each saves its state on the way out, so state
				// stays open until they end.
				h.clientStreams.close()
				log.Info().Msg("closing batcher")
				h.mapBatcher.Close()
				log.Info().Msg("waiting for netmap stream to close")
				h.clientStreams.wait(shutdownCtx)
				log.Info().Msg("closing Noise tunnels")
				h.noiseTunnels.closeAll()

				// The deferred stops above release the rest, state last.
				return nil
			}
		}
	})

	return errorGroup.Wait()
}

// shutdownTimeout bounds the whole drain; tests shorten it.
var shutdownTimeout = types.HTTPShutdownTimeout

// httpListener is one HTTP server and the listener it serves on.
type httpListener struct {
	name string
	srv  *http.Server
	ln   net.Listener
}

// serve treats a graceful Shutdown as success so only a real failure
// cancels the group.
func (l *httpListener) serve() error {
	err := l.srv.Serve(l.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}

// close stops serving at once. It follows shutdown on a graceful stop,
// where it has nothing left to do, and replaces it on an early return.
func (l *httpListener) close() {
	if l != nil {
		_ = l.srv.Close()
	}
}

// shutdown does nothing on nil, so a listener the config turned off needs
// no check at the call site.
func (l *httpListener) shutdown(ctx context.Context) {
	if l == nil {
		return
	}

	log.Info().Msgf("shutting down %s", l.name)

	err := l.srv.Shutdown(ctx)
	if err != nil {
		log.Error().Err(err).Msgf("failed to shut down %s", l.name)
	}
}

// listenSocket serves both Huma APIs over the unix socket without TLS or
// auth: socket access implies trust. WithLocalTrust marks these requests so
// each API's security middleware skips the credential check. v2 paths route
// to the v2 mux; everything else (the v1 paths) to v1.
func (h *Headscale) listenSocket(ctx context.Context, apiV1Mux, apiV2Mux http.Handler) (*httpListener, error) {
	err := h.ensureUnixSocketIsAbsent(ctx)
	if err != nil {
		return nil, fmt.Errorf("removing old socket file: %w", err)
	}

	socketDir := filepath.Dir(h.cfg.UnixSocket)

	err = util.EnsureDir(socketDir)
	if err != nil {
		return nil, fmt.Errorf("setting up unix socket: %w", err)
	}

	socketListener, err := new(net.ListenConfig).Listen(ctx, "unix", h.cfg.UnixSocket)
	if err != nil {
		return nil, fmt.Errorf("setting up socket: %w", err)
	}

	// Change socket permissions
	if err := os.Chmod(h.cfg.UnixSocket, fs.FileMode(h.cfg.UnixSocketPermission)); err != nil { //nolint:noinlineerr
		_ = socketListener.Close()

		return nil, fmt.Errorf("changing socket permission: %w", err)
	}

	socketHandler := http.NewServeMux()
	socketHandler.Handle("/api/v2/", apiv2.WithLocalTrust(apiV2Mux))
	socketHandler.Handle("/", apiv1.WithLocalTrust(apiV1Mux))

	return &httpListener{
		name: "api server (socket)",
		srv: &http.Server{
			Handler:     socketHandler,
			ReadTimeout: types.HTTPTimeout,
		},
		ln: socketListener,
	}, nil
}

// listenMain binds listen_addr, with TLS when tlsConfig is set.
func (h *Headscale) listenMain(ctx context.Context, tlsConfig *tls.Config, router http.Handler) (*httpListener, error) {
	httpServer := &http.Server{
		Addr:        string(h.cfg.Addr),
		Handler:     router,
		ReadTimeout: types.HTTPTimeout,

		// Long polling should not have any timeout, this is overridden
		// further down the chain
		WriteTimeout: types.HTTPTimeout,
	}

	var (
		mainLn net.Listener
		err    error
	)

	if tlsConfig != nil {
		httpServer.TLSConfig = tlsConfig
		mainLn, err = tls.Listen("tcp", string(h.cfg.Addr), tlsConfig)
	} else {
		mainLn, err = new(net.ListenConfig).Listen(ctx, "tcp", string(h.cfg.Addr))
	}

	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "main HTTP",
			YAMLKey:  "listen_addr",
			Addr:     string(h.cfg.Addr),
			Err:      err,
		}
	}

	log.Info().
		Msgf("listening and serving HTTP on: %s", h.cfg.Addr)

	return &httpListener{name: "main http server", srv: httpServer, ln: mainLn}, nil
}

// listenInsecureTLS binds HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR with a
// self-signed certificate. Nil when unset.
func listenInsecureTLS(router http.Handler) (*httpListener, error) {
	addr := derpServer.DebugInsecureTLSListenAddr()
	if addr == "" {
		return nil, nil //nolint:nilnil // nil listener means off
	}

	insecureTLSConfig, err := selfSignedTLSConfig()
	if err != nil {
		return nil, fmt.Errorf("creating self-signed TLS certificate: %w", err)
	}

	insecureTLSListener, err := tls.Listen("tcp", addr, insecureTLSConfig)
	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "insecure TLS",
			YAMLKey:  "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
			Addr:     addr,
			Err:      err,
		}
	}

	log.Warn().
		Str("addr", addr).
		Msg("serving TLS with a self-signed certificate (HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR); for tests only")

	return &httpListener{
		name: "insecure TLS server",
		srv: &http.Server{
			Handler:      router,
			ReadTimeout:  types.HTTPTimeout,
			WriteTimeout: types.HTTPTimeout,
		},
		ln: insecureTLSListener,
	}, nil
}

// listenMetrics binds metrics_listen_addr. Nil when unset.
func (h *Headscale) listenMetrics(ctx context.Context) (*httpListener, error) {
	if h.cfg.MetricsAddr == "" {
		log.Info().Msg("metrics server disabled (metrics_listen_addr is empty)")

		return nil, nil //nolint:nilnil // nil listener means off
	}

	debugHTTPListener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", string(h.cfg.MetricsAddr))
	if err != nil {
		return nil, &types.ListenerBindError{
			Listener: "metrics",
			YAMLKey:  "metrics_listen_addr",
			Addr:     string(h.cfg.MetricsAddr),
			Err:      err,
		}
	}

	log.Info().
		Msgf("listening and serving debug and metrics on: %s", h.cfg.MetricsAddr)

	return &httpListener{name: "debug http server", srv: h.debugHTTPServer(), ln: debugHTTPListener}, nil
}

// startEphemeralGC starts the ephemeral node garbage collector and schedules
// the ephemeral nodes already stored. Nodes still around after a restart
// reconnect, which cancels their collection.
func (h *Headscale) startEphemeralGC() {
	go h.ephemeralGC.Start()

	for _, node := range h.state.ListEphemeralNodes().All() {
		h.ephemeralGC.Schedule(node.ID(), h.cfg.Node.Ephemeral.InactivityTimeout)
	}
}

// startExtraRecords loads dns.extra_records_path and watches it. The
// returned stop closes the watcher and waits for it.
func (h *Headscale) startExtraRecords() (func(), error) {
	if h.cfg.DNSConfig.ExtraRecordsPath == "" {
		return func() {}, nil
	}

	var err error

	h.extraRecordMan, err = dns.NewExtraRecordsManager(h.cfg.DNSConfig.ExtraRecordsPath)
	if err != nil {
		return nil, fmt.Errorf("setting up extrarecord manager: %w", err)
	}

	h.cfg.SetExtraRecords(h.extraRecordMan.Records())

	var watcher sync.WaitGroup

	watcher.Go(h.extraRecordMan.Run)

	return func() {
		h.extraRecordMan.Close()
		watcher.Wait()
	}, nil
}

// reload swaps in the TLS certificate now on disk and reloads the policy.
// A failed step logs and keeps what was in force.
func (h *Headscale) reload(tlsBundle *tlsBundle) {
	if tlsBundle.Reload != nil {
		err := tlsBundle.Reload()
		if err != nil {
			log.Error().Err(err).Msg("reloading TLS certificate failed, still serving the previous one")
		}
	}

	if h.cfg.Policy.IsEmpty() {
		return
	}

	log.Info().Msg("Reloading ACL policy")

	changes, err := h.state.ReloadPolicy()
	h.Change(changes...)

	if err != nil {
		log.Error().Err(err).Msgf("reloading policy")
	}
}

// stopTLS ends certificate maintenance.
func stopTLS(tlsBundle *tlsBundle) {
	if tlsBundle.Stop != nil {
		tlsBundle.Stop()
	}
}

// closeChallenges removes the ACME challenge records still pending, for at
// most the shutdown deadline.
func (h *Headscale) closeChallenges() {
	if h.challenges != nil {
		log.Info().Msg("removing pending ACME challenge records")

		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()

		h.challenges.Close(ctx)
	}
}

// closeState closes the state and its database. Nothing may write after.
func (h *Headscale) closeState() {
	log.Info().Msg("closing state and database")

	err := h.state.Close()
	if err != nil {
		log.Error().Err(err).Msg("failed to close state")
	}

	log.Info().Msg("Headscale stopped")
}

// closeOIDC stops the OIDC state cache's TTL sweeper goroutine.
func (h *Headscale) closeOIDC() {
	if p, ok := h.authProvider.(*AuthProviderOIDC); ok {
		p.authCache.Close()
	}
}

// closeDERP disconnects the embedded DERP server's clients.
func (h *Headscale) closeDERP() {
	log.Info().Msg("closing embedded DERP server")

	err := h.DERPServer.Close()
	if err != nil {
		log.Error().Err(err).Msg("failed to close embedded DERP server")
	}
}

// sdNotify tells systemd, under Type=notify, what the server is doing. A
// failure only logs: the server runs the same without it.
func sdNotify(state string) {
	err := util.SDNotify(state)
	if err != nil {
		log.Warn().Err(err).Str("state", state).Msg("notifying systemd")
	}
}
