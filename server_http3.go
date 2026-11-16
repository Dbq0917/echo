// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: © 2015 LabStack LLC and Echo contributors

package echo

import (
	stdContext "context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const defaultHTTP3AltSvcMaxAge = 30 * 24 * time.Hour

// HTTP3Config configures the optional HTTP/3 (QUIC) listener.
//
// HTTP/3 requests are served by the same http.Handler (and therefore the same Echo router,
// middleware chain and error handler) as HTTP/1.1 and HTTP/2 requests.
type HTTP3Config struct {
	// Address specifies the UDP address to listen on. When empty, the address of the regular TCP
	// listener is reused, which means HTTP/3 uses the same host and port number as TCP.
	//
	// Use ":0" to let the operating system choose a separate ephemeral UDP port.
	Address string

	// Listener is an optional existing UDP packet connection. When set, Address is ignored and
	// the listener is not closed by Echo.
	Listener net.PacketConn

	// ListenerAddrFunc is called after the UDP listener has been created. It is useful in tests
	// when Address contains port 0.
	ListenerAddrFunc func(addr net.Addr)

	// TLSConfig is used for QUIC. When nil, the StartConfig TLSConfig is shared with HTTP/3.
	// The configuration is cloned before the HTTP/3 ALPN protocol is added, so the original
	// configuration and the TCP TLS listener are not modified.
	TLSConfig *tls.Config

	// QUICConfig provides QUIC transport parameters. For example, MaxIdleTimeout and
	// KeepAlivePeriod control how long an idle connection may survive a network change.
	QUICConfig *quic.Config

	// BeforeServeFunc is called after the HTTP/3 server is configured and before it starts serving.
	BeforeServeFunc func(s *http3.Server) error

	// AltSvc is the full Alt-Svc header value advertised on TCP responses. When empty, Echo
	// generates `h3=":<port>"; ma=<AltSvcMaxAge>`.
	AltSvc string

	// AltSvcPort is the UDP port advertised in Alt-Svc. Set it when a load balancer forwards a
	// different external UDP port to this server. When zero, the listener port is advertised.
	AltSvcPort int

	// AltSvcMaxAge is the Alt-Svc freshness lifetime. Zero uses 30 days. Negative values
	// advertise `ma=0` so clients stop using HTTP/3 after the current connection.
	AltSvcMaxAge time.Duration

	// DisableAltSvc prevents Echo from adding an Alt-Svc header to TCP responses.
	DisableAltSvc bool

	// MaxHeaderBytes controls the maximum size of HTTP/3 request headers. Zero uses the
	// net/http default.
	MaxHeaderBytes int

	// IdleTimeout controls how long an idle HTTP/3 connection is kept open. Zero disables the
	// HTTP/3 idle timeout. QUICConfig.MaxIdleTimeout still applies at the transport layer.
	IdleTimeout time.Duration

	// EnableDatagrams enables HTTP/3 datagrams (RFC 9297).
	EnableDatagrams bool

	// ConnContext optionally modifies the context used for a new QUIC connection.
	ConnContext func(ctx stdContext.Context, c *quic.Conn) stdContext.Context
}

func (sc StartConfig) setupHTTP3(ctx stdContext.Context, logger *slog.Logger, tcpListener net.Listener, handler http.Handler) (*http3.Server, net.PacketConn, bool, error) {
	cfg := sc.HTTP3
	tlsConfig := cfg.TLSConfig
	if tlsConfig == nil {
		tlsConfig = sc.TLSConfig
	}
	if tlsConfig == nil {
		return nil, nil, false, ErrHTTP3RequiresTLS
	}
	tlsConfig = tlsConfig.Clone()
	if tlsConfig.MinVersion < tls.VersionTLS13 {
		tlsConfig.MinVersion = tls.VersionTLS13
	}

	conn := cfg.Listener
	owned := false
	if conn == nil {
		address := cfg.Address
		if address == "" {
			var err error
			address, err = http3AddressFromTCP(tcpListener.Addr())
			if err != nil {
				return nil, nil, false, err
			}
		}
		lc := net.ListenConfig{}
		packetConn, err := lc.ListenPacket(ctx, "udp", address)
		if err != nil {
			return nil, nil, false, err
		}
		conn = packetConn
		owned = true
	}

	server := &http3.Server{
		Addr:            cfg.Address,
		Port:            cfg.AltSvcPort,
		TLSConfig:       tlsConfig,
		QUICConfig:      cfg.QUICConfig,
		Handler:         handler,
		EnableDatagrams: cfg.EnableDatagrams,
		MaxHeaderBytes:  cfg.MaxHeaderBytes,
		IdleTimeout:     cfg.IdleTimeout,
		ConnContext:     cfg.ConnContext,
		Logger:          logger,
	}
	return server, conn, owned, nil
}

func http3AddressFromTCP(addr net.Addr) (string, error) {
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", fmt.Errorf("echo: cannot derive HTTP/3 address from TCP listener %q: %w", addr, err)
	}
	return net.JoinHostPort(host, port), nil
}

func (cfg *HTTP3Config) altSvcHeader(conn net.PacketConn, advertisedPort int) string {
	if cfg.DisableAltSvc {
		return ""
	}
	if cfg.AltSvc != "" {
		return cfg.AltSvc
	}

	port := advertisedPort
	if port == 0 {
		port = cfg.AltSvcPort
	}
	if port == 0 {
		_, portString, err := net.SplitHostPort(conn.LocalAddr().String())
		if err != nil {
			return ""
		}
		if port, err = net.LookupPort("udp", portString); err != nil {
			return ""
		}
	}
	if port <= 0 {
		return ""
	}

	maxAge := cfg.AltSvcMaxAge
	if maxAge == 0 {
		maxAge = defaultHTTP3AltSvcMaxAge
	}
	seconds := int64(maxAge / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	return fmt.Sprintf(`h3=":%d"; ma=%d`, port, seconds)
}

type altSvcHandler struct {
	next  http.Handler
	value string
}

func (h altSvcHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(HeaderAltSvc, h.value)
	h.next.ServeHTTP(w, r)
}
