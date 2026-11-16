// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: © 2015 LabStack LLC and Echo contributors

package echo

import (
	"cmp"
	stdContext "context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const (
	banner = "Echo (v%s). High performance, minimalist Go web framework https://echo.labstack.com"
)

// StartConfig is for creating configured http.Server instance to start serve http(s) requests with given Echo instance
type StartConfig struct {
	// Address specifies the address where listener will start listening on to serve HTTP(s) requests
	Address string

	// HTTP3 enables HTTP/3 over QUIC. HTTP/3 uses a UDP listener in addition to the regular TCP listener,
	// so both protocols can be served by the same Echo instance. HTTP/3 requires TLS: use StartTLS or
	// provide a configured TLSConfig. When nil, HTTP/3 is disabled and the server behaves exactly as before.
	HTTP3 *HTTP3Config

	// HideBanner instructs Start* method not to print banner when starting the Server.
	HideBanner bool
	// HidePort instructs Start* method not to print port when starting the Server.
	HidePort bool

	// CertFilesystem is filesystem is used to read `certFile` and `keyFile` when StartTLS method is called.
	CertFilesystem fs.FS

	// TLSConfig is used to configure TLS. If Listener is set, TLSConfig is not used to create the listener.
	TLSConfig *tls.Config

	// Listener is used to start server with the custom listener.
	Listener net.Listener
	// ListenerNetwork is used configure on which Network listener will use.
	// If Listener is set, ListenerNetwork is not used.
	ListenerNetwork string
	// ListenerAddrFunc will be called after listener is created and started to listen for connections. This is useful in
	// testing situations when server is started on random port `address = ":0"` in that case you can get actual port where
	// listener is listening on.
	ListenerAddrFunc func(addr net.Addr)

	// GracefulTimeout is timeout value (defaults to 10sec) graceful shutdown will wait for server to handle ongoing requests
	// before shutting down the server.
	GracefulTimeout time.Duration
	// OnShutdownError is called when graceful shutdown results an error. for example when listeners are not shut down within
	// given timeout
	OnShutdownError func(err error)

	// BeforeServeFunc is callback that is called just before server starts to serve HTTP request.
	// Use this callback when you want to configure http.Server different timeouts/limits/etc
	BeforeServeFunc func(s *http.Server) error
}

// Start starts given Handler with HTTP(s) server.
func (sc StartConfig) Start(ctx stdContext.Context, h http.Handler) error {
	return sc.start(ctx, h)
}

// StartTLS starts given Handler with HTTPS server.
// If `certFile` or `keyFile` is `string` the values are treated as file paths.
// If `certFile` or `keyFile` is `[]byte` the values are treated as the certificate or key as-is.
func (sc StartConfig) StartTLS(ctx stdContext.Context, h http.Handler, certFile, keyFile any) error {
	certFs := sc.CertFilesystem
	if certFs == nil {
		certFs = os.DirFS(".")
	}
	cert, err := filepathOrContent(certFile, certFs)
	if err != nil {
		return err
	}
	key, err := filepathOrContent(keyFile, certFs)
	if err != nil {
		return err
	}
	cer, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return err
	}
	if sc.TLSConfig == nil {
		sc.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2"},
			//NextProtos: []string{"http/1.1"}, // Disallow "h2", allow http
		}
	}
	sc.TLSConfig.Certificates = []tls.Certificate{cer}
	return sc.start(ctx, h)
}

// start starts handler with HTTP(s) server.
func (sc StartConfig) start(ctx stdContext.Context, h http.Handler) error {
	var logger *slog.Logger
	if e, ok := h.(*Echo); ok {
		logger = e.Logger
	} else {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, nil))
	}

	server := http.Server{
		Handler:  h,
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelError),
		// defaults for GoSec rule G112 // https://github.com/securego/gosec
		// G112 (CWE-400): Potential Slowloris Attack because ReadHeaderTimeout is not configured in the http.Server
		ReadTimeout: 30 * time.Second,
		// WriteTimeout is a max time allowed to write the response
		// IMPORTANT: set this to 0 when using Server-Sent-Events (SSE) or some larger duration when serving static files
		// WriteTimeout: 30 * time.Second,
	}

	listener := sc.Listener
	if listener == nil {
		listenerNetwork := cmp.Or(sc.ListenerNetwork, "tcp")

		ln, err := (&net.ListenConfig{}).Listen(ctx, listenerNetwork, sc.Address)
		if err != nil {
			return err
		}
		listener = ln

		if sc.TLSConfig != nil {
			listener = tls.NewListener(listener, sc.TLSConfig)
		}
	}

	var http3Server *http3.Server
	var http3Conn net.PacketConn
	var http3ConnOwned bool
	if sc.HTTP3 != nil {
		var err error
		http3Server, http3Conn, http3ConnOwned, err = sc.setupHTTP3(ctx, logger, listener, h)
		if err != nil {
			_ = listener.Close()
			return err
		}
		if http3ConnOwned {
			defer http3Conn.Close()
		}
	}

	if sc.ListenerAddrFunc != nil {
		sc.ListenerAddrFunc(listener.Addr())
	}
	if sc.HTTP3 != nil && sc.HTTP3.ListenerAddrFunc != nil {
		sc.HTTP3.ListenerAddrFunc(http3Conn.LocalAddr())
	}

	if sc.BeforeServeFunc != nil {
		if err := sc.BeforeServeFunc(&server); err != nil {
			closeListeners(listener, http3Server, http3Conn, http3ConnOwned)
			return err
		}
	}
	if sc.HTTP3 != nil {
		// Keep the HTTP/3 listener on the same handler as TCP, including any handler replacement
		// performed by BeforeServeFunc. HTTP3.BeforeServeFunc can still customize HTTP/3 alone.
		http3Server.Handler = server.Handler
		if sc.HTTP3.BeforeServeFunc != nil {
			if err := sc.HTTP3.BeforeServeFunc(http3Server); err != nil {
				closeListeners(listener, http3Server, http3Conn, http3ConnOwned)
				return err
			}
		}
		// Prefer http3.Server.Port so BeforeServeFunc can set an externally visible UDP port.
		if http3AltSvc := sc.HTTP3.altSvcHeader(http3Conn, http3Server.Port); http3AltSvc != "" {
			server.Handler = altSvcHandler{next: server.Handler, value: http3AltSvc}
		}
	}
	if !sc.HideBanner {
		bannerText := fmt.Sprintf(banner, Version)
		logger.Info(bannerText, "version", Version)
	}
	if !sc.HidePort {
		logger.Info("http(s) server started", "address", listener.Addr().String())
	}

	wg := sync.WaitGroup{}
	defer wg.Wait() // wait for graceful shutdown goroutine to finish

	gCtx, cancel := stdContext.WithCancel(ctx) // end graceful goroutine when Serve returns early
	defer cancel()

	if sc.GracefulTimeout >= 0 {
		wg.Go(func() {
			gracefulShutdown(gCtx, &sc, &server, http3Server, logger)
		})
	}

	if http3Server != nil {
		http3ErrCh := make(chan error, 1)
		wg.Go(func() {
			err := http3Server.Serve(http3Conn)
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			if err != nil {
				// A broken QUIC listener must not leave the TCP listener running silently.
				_ = server.Close()
			}
			http3ErrCh <- err
		})

		serveErr := server.Serve(listener)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			_ = http3Server.Close()
			<-http3ErrCh
			return serveErr
		}
		if sc.GracefulTimeout < 0 || ctx.Err() == nil {
			// The TCP server stopped without a shutdown request (for example it was closed through
			// BeforeServeFunc). Do not leave the HTTP/3 listener running on its own.
			_ = http3Server.Close()
		}
		if err := <-http3ErrCh; err != nil {
			return err
		}
		return nil
	}

	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func closeListeners(listener net.Listener, http3Server *http3.Server, http3Conn net.PacketConn, http3ConnOwned bool) {
	_ = listener.Close()
	if http3Server != nil {
		_ = http3Server.Close()
	}
	if http3ConnOwned {
		_ = http3Conn.Close()
	}
}

func filepathOrContent(fileOrContent any, certFilesystem fs.FS) (content []byte, err error) {
	switch v := fileOrContent.(type) {
	case string:
		return fs.ReadFile(certFilesystem, v)
	case []byte:
		return v, nil
	default:
		return nil, ErrInvalidCertOrKeyType
	}
}

func gracefulShutdown(shutdownCtx stdContext.Context, sc *StartConfig, server *http.Server, http3Server *http3.Server, logger *slog.Logger) {
	<-shutdownCtx.Done() // wait until shutdown context is closed.
	// note: is server if closed by other means this method is still run but is good as no-op

	timeout := sc.GracefulTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	waitShutdownCtx, cancel := stdContext.WithTimeout(stdContext.Background(), timeout)
	defer cancel()

	if http3Server == nil {
		if err := server.Shutdown(waitShutdownCtx); err != nil {
			// we end up here when listeners are not shut down within given timeout
			if sc.OnShutdownError != nil {
				sc.OnShutdownError(err)
				return
			}
			logger.Error("failed to shut down server within given timeout", "error", err)
		}
		return
	}

	var (
		tcpErr error
		h3Err  error
		wg     sync.WaitGroup
	)
	wg.Go(func() {
		tcpErr = server.Shutdown(waitShutdownCtx)
	})
	if http3Server != nil {
		wg.Go(func() {
			h3Err = http3Server.Shutdown(waitShutdownCtx)
		})
	}
	wg.Wait()

	if err := errors.Join(tcpErr, h3Err); err != nil {
		// we end up here when listeners are not shut down within given timeout
		if sc.OnShutdownError != nil {
			sc.OnShutdownError(err)
			return
		}
		logger.Error("failed to shut down server within given timeout", "error", err)
	}
}
