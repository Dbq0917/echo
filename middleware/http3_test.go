// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: © 2015 LabStack LLC and Echo contributors

package middleware

import (
	"bytes"
	stdContext "context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTP3MiddlewareSemantics(t *testing.T) {
	e := echo.New()
	e.Use(Recover(), BodyLimit(1024), ContextTimeout(150*time.Millisecond))
	e.GET("/ok", func(c *echo.Context) error {
		return c.String(http.StatusOK, "OK")
	})
	e.GET("/panic", func(c *echo.Context) error {
		panic("boom")
	})
	e.GET("/timeout", func(c *echo.Context) error {
		<-c.Request().Context().Done()
		return c.Request().Context().Err()
	})
	e.POST("/limited", func(c *echo.Context) error {
		_, err := io.Copy(io.Discard, c.Request().Body)
		return err
	})

	tcpAddrCh := make(chan string, 1)
	udpAddrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	ctx, cancel := stdContext.WithCancel(stdContext.Background())
	go func() {
		errCh <- (&echo.StartConfig{
			Address:         "127.0.0.1:0",
			CertFilesystem:  os.DirFS(".."),
			HideBanner:      true,
			HidePort:        true,
			GracefulTimeout: time.Second,
			ListenerAddrFunc: func(addr net.Addr) {
				tcpAddrCh <- addr.String()
			},
			HTTP3: &echo.HTTP3Config{
				ListenerAddrFunc: func(addr net.Addr) {
					udpAddrCh <- addr.String()
				},
			},
		}).StartTLS(ctx, e, "_fixture/certs/cert.pem", "_fixture/certs/key.pem")
	}()

	var tcpAddr, udpAddr string
	select {
	case tcpAddr = <-tcpAddrCh:
	case err := <-errCh:
		cancel()
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for TCP listener")
	}
	select {
	case udpAddr = <-udpAddrCh:
	case err := <-errCh:
		cancel()
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for HTTP/3 listener")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			assert.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("timed out waiting for server shutdown")
		}
	})

	cert, err := os.ReadFile("../_fixture/certs/cert.pem")
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(cert))

	h2Transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
		},
	}
	t.Cleanup(h2Transport.CloseIdleConnections)
	h2Client := &http.Client{Transport: h2Transport, Timeout: 5 * time.Second}

	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
		},
	}
	t.Cleanup(func() {
		_ = h3Transport.Close()
	})
	h3Client := &http.Client{Transport: h3Transport, Timeout: 5 * time.Second}

	testCases := []struct {
		name       string
		method     string
		path       string
		body       []byte
		wantStatus int
	}{
		{name: "ok", method: http.MethodGet, path: "/ok", wantStatus: http.StatusOK},
		{name: "recover", method: http.MethodGet, path: "/panic", wantStatus: http.StatusInternalServerError},
		{name: "timeout", method: http.MethodGet, path: "/timeout", wantStatus: http.StatusServiceUnavailable},
		{name: "body limit", method: http.MethodPost, path: "/limited", body: bytes.Repeat([]byte("x"), 2048), wantStatus: http.StatusRequestEntityTooLarge},
	}

	for _, protocol := range []struct {
		name   string
		addr   string
		client *http.Client
	}{
		{name: "HTTP/2", addr: tcpAddr, client: h2Client},
		{name: "HTTP/3", addr: udpAddr, client: h3Client},
	} {
		for _, tc := range testCases {
			t.Run(protocol.name+"/"+tc.name, func(t *testing.T) {
				var body io.Reader
				if tc.body != nil {
					body = bytes.NewReader(tc.body)
				}
				req, err := http.NewRequest(tc.method, "https://"+protocol.addr+tc.path, body)
				require.NoError(t, err)
				if tc.body != nil {
					req.ContentLength = -1 // force BodyLimit to enforce the limit while reading
				}
				resp, err := protocol.client.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				_, err = io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)
				assert.Equal(t, tc.wantStatus, resp.StatusCode)
			})
		}
	}
}
