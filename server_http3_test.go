// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: © 2015 LabStack LLC and Echo contributors

package echo

import (
	"bytes"
	stdContext "context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testHTTP3Server struct {
	tcpAddr string
	udpAddr string
	cancel  stdContext.CancelFunc
	errCh   chan error
}

func startHTTP3Server(t *testing.T, e *Echo, configure func(*HTTP3Config)) *testHTTP3Server {
	t.Helper()

	tcpAddrCh := make(chan string, 1)
	udpAddrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	h3Config := &HTTP3Config{
		ListenerAddrFunc: func(addr net.Addr) {
			udpAddrCh <- addr.String()
		},
	}
	if configure != nil {
		configure(h3Config)
	}

	ctx, cancel := stdContext.WithCancel(stdContext.Background())
	s := &testHTTP3Server{
		cancel: cancel,
		errCh:  errCh,
	}
	go func() {
		errCh <- (&StartConfig{
			Address:         "127.0.0.1:0",
			HideBanner:      true,
			HidePort:        true,
			GracefulTimeout: time.Second,
			ListenerAddrFunc: func(addr net.Addr) {
				tcpAddrCh <- addr.String()
			},
			HTTP3: h3Config,
		}).StartTLS(ctx, e, "_fixture/certs/cert.pem", "_fixture/certs/key.pem")
	}()

	select {
	case s.tcpAddr = <-tcpAddrCh:
	case err := <-errCh:
		cancel()
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for TCP listener")
	}
	select {
	case s.udpAddr = <-udpAddrCh:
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
	return s
}

func testCertPool(t *testing.T) *x509.CertPool {
	t.Helper()
	cert, err := os.ReadFile("_fixture/certs/cert.pem")
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(cert))
	return pool
}

func http3TestClient(t *testing.T) *http.Client {
	t.Helper()
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    testCertPool(t),
			ServerName: "localhost",
		},
	}
	t.Cleanup(func() {
		_ = transport.Close()
	})
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func tcpTestClient(t *testing.T, proto string) *http.Client {
	t.Helper()
	transport := &http.Transport{
		ForceAttemptHTTP2: proto == "h2",
		TLSClientConfig: &tls.Config{
			RootCAs:    testCertPool(t),
			ServerName: "localhost",
			NextProtos: []string{proto},
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func getBody(t *testing.T, client *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := client.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, string(body)
}

func TestStartConfig_HTTP3CoexistsWithHTTP1AndHTTP2(t *testing.T) {
	e := New()
	e.GET("/ok", func(c *Context) error {
		return c.String(http.StatusOK, "OK")
	})
	s := startHTTP3Server(t, e, nil)

	_, tcpPort, err := net.SplitHostPort(s.tcpAddr)
	require.NoError(t, err)
	_, udpPort, err := net.SplitHostPort(s.udpAddr)
	require.NoError(t, err)
	assert.Equal(t, tcpPort, udpPort, "HTTP/3 should reuse the TCP port when no address is configured")

	expectedAltSvc := fmt.Sprintf(`h3=":%s"; ma=2592000`, udpPort)
	baseURL := "https://" + s.tcpAddr

	h2Resp, h2Body := getBody(t, tcpTestClient(t, "h2"), baseURL+"/ok")
	assert.Equal(t, 2, h2Resp.ProtoMajor)
	assert.Equal(t, http.StatusOK, h2Resp.StatusCode)
	assert.Equal(t, "OK", h2Body)
	assert.Equal(t, expectedAltSvc, h2Resp.Header.Get(HeaderAltSvc))

	h1Resp, h1Body := getBody(t, tcpTestClient(t, "http/1.1"), baseURL+"/ok")
	assert.Equal(t, 1, h1Resp.ProtoMajor)
	assert.Equal(t, http.StatusOK, h1Resp.StatusCode)
	assert.Equal(t, "OK", h1Body)
	assert.Equal(t, expectedAltSvc, h1Resp.Header.Get(HeaderAltSvc))

	h3URL := "https://" + s.udpAddr
	h3Resp, h3Body := getBody(t, http3TestClient(t), h3URL+"/ok")
	assert.Equal(t, 3, h3Resp.ProtoMajor)
	assert.Equal(t, http.StatusOK, h3Resp.StatusCode)
	assert.Equal(t, "OK", h3Body)
}

func TestStartConfig_HTTP3StreamingResponse(t *testing.T) {
	e := New()
	e.GET("/stream", func(c *Context) error {
		c.Response().WriteHeader(http.StatusOK)
		_, _ = c.Response().Write([]byte("one"))
		c.Response().(http.Flusher).Flush()
		time.Sleep(100 * time.Millisecond)
		_, err := c.Response().Write([]byte("two"))
		return err
	})
	s := startHTTP3Server(t, e, nil)

	resp, err := http3TestClient(t).Get("https://" + s.udpAddr + "/stream")
	require.NoError(t, err)
	defer resp.Body.Close()

	first := make([]byte, 3)
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(resp.Body, first)
		readDone <- err
	}()

	select {
	case err := <-readDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("first streamed chunk was not delivered before the handler completed")
	}
	assert.Equal(t, "one", string(first))

	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "two", string(rest))
}

func TestStartConfig_HTTP3LargeRequestDoesNotBlockOtherRequests(t *testing.T) {
	uploadStarted := make(chan struct{})
	e := New()
	e.POST("/upload", func(c *Context) error {
		select {
		case <-uploadStarted:
		default:
			close(uploadStarted)
		}
		_, err := io.Copy(io.Discard, c.Request().Body)
		return err
	})
	e.GET("/fast", func(c *Context) error {
		return c.String(http.StatusOK, "fast")
	})
	s := startHTTP3Server(t, e, nil)

	client := http3TestClient(t)
	bodyReader, bodyWriter := io.Pipe()
	uploadDone := make(chan error, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, "https://"+s.udpAddr+"/upload", bodyReader)
		if err != nil {
			uploadDone <- err
			return
		}
		req.ContentLength = -1
		resp, err := client.Do(req)
		if err != nil {
			uploadDone <- err
			return
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		if err == nil && resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("unexpected upload status: %d", resp.StatusCode)
		}
		uploadDone <- err
	}()

	select {
	case <-uploadStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("large upload did not start")
	}

	start := time.Now()
	resp, body := getBody(t, client, "https://"+s.udpAddr+"/fast")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "fast", body)
	assert.Less(t, time.Since(start), time.Second, "a blocked request body must not block another HTTP/3 stream")

	chunk := bytes.Repeat([]byte("x"), 64<<10)
	writeErrCh := make(chan error, 1)
	go func() {
		for i := 0; i < 128; i++ {
			if _, err := bodyWriter.Write(chunk); err != nil {
				writeErrCh <- err
				return
			}
		}
		writeErrCh <- bodyWriter.Close()
	}()

	select {
	case err := <-writeErrCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out writing large request body")
	}
	select {
	case err := <-uploadDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for upload response")
	}
}

func TestStartConfig_HTTP3RequiresTLS(t *testing.T) {
	e := New()
	err := (&StartConfig{
		Address: "127.0.0.1:0",
		HTTP3:   &HTTP3Config{},
	}).Start(stdContext.Background(), e)
	assert.ErrorIs(t, err, ErrHTTP3RequiresTLS)
}

func TestStartConfig_HTTP3DisabledDoesNotAddAltSvc(t *testing.T) {
	e := New()
	e.GET("/ok", func(c *Context) error {
		return c.String(http.StatusOK, "OK")
	})
	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	ctx, cancel := stdContext.WithCancel(stdContext.Background())
	defer cancel()
	go func() {
		errCh <- (&StartConfig{
			Address:         "127.0.0.1:0",
			HideBanner:      true,
			HidePort:        true,
			GracefulTimeout: time.Second,
			ListenerAddrFunc: func(addr net.Addr) {
				addrCh <- addr.String()
			},
		}).StartTLS(ctx, e, "_fixture/certs/cert.pem", "_fixture/certs/key.pem")
	}()
	addr := <-addrCh

	client := tcpTestClient(t, "h2")
	resp, body := getBody(t, client, "https://"+addr+"/ok")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "OK", body)
	assert.Empty(t, resp.Header.Get(HeaderAltSvc))

	client.CloseIdleConnections()
	cancel()
	require.NoError(t, <-errCh)
}

func TestStartConfig_HTTP3CustomAltSvc(t *testing.T) {
	e := New()
	e.GET("/ok", func(c *Context) error {
		return c.String(http.StatusOK, "OK")
	})
	s := startHTTP3Server(t, e, func(config *HTTP3Config) {
		config.AltSvcPort = 8443
		config.AltSvcMaxAge = time.Hour
	})

	resp, body := getBody(t, tcpTestClient(t, "h2"), "https://"+s.tcpAddr+"/ok")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "OK", body)
	assert.Equal(t, `h3=":8443"; ma=3600`, resp.Header.Get(HeaderAltSvc))
}

func TestStartConfig_HTTP3BeforeServeCanSetAdvertisedPort(t *testing.T) {
	e := New()
	e.GET("/ok", func(c *Context) error {
		return c.String(http.StatusOK, "OK")
	})
	s := startHTTP3Server(t, e, func(config *HTTP3Config) {
		config.BeforeServeFunc = func(server *http3.Server) error {
			server.Port = 9443
			return nil
		}
	})

	resp, body := getBody(t, tcpTestClient(t, "h2"), "https://"+s.tcpAddr+"/ok")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "OK", body)
	assert.Equal(t, `h3=":9443"; ma=2592000`, resp.Header.Get(HeaderAltSvc))
}

func TestStartConfig_HTTP3ConnectionMigration(t *testing.T) {
	e := New()
	e.GET("/ok", func(c *Context) error {
		return c.String(http.StatusOK, "OK")
	})
	s := startHTTP3Server(t, e, nil)

	udpConn1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	transport1 := &quic.Transport{Conn: udpConn1}
	defer transport1.Close()

	udpConn2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	transport2 := &quic.Transport{Conn: udpConn2}
	defer transport2.Close()

	var (
		connMu sync.Mutex
		conn   *quic.Conn
	)
	serverAddr, err := net.ResolveUDPAddr("udp", s.udpAddr)
	require.NoError(t, err)
	clientTransport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    testCertPool(t),
			ServerName: "localhost",
		},
		Dial: func(ctx stdContext.Context, _ string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
			connMu.Lock()
			defer connMu.Unlock()
			if conn != nil {
				return conn, nil
			}
			var err error
			conn, err = transport1.Dial(ctx, serverAddr, tlsConfig, quicConfig)
			return conn, err
		},
	}
	defer clientTransport.Close()
	client := &http.Client{Transport: clientTransport, Timeout: 5 * time.Second}
	url := "https://" + s.udpAddr + "/ok"

	resp, body := getBody(t, client, url)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "OK", body)

	connMu.Lock()
	activeConn := conn
	connMu.Unlock()
	require.NotNil(t, activeConn)

	path, err := activeConn.AddPath(transport2)
	require.NoError(t, err)
	probeCtx, probeCancel := stdContext.WithTimeout(stdContext.Background(), 3*time.Second)
	defer probeCancel()
	require.NoError(t, path.Probe(probeCtx))
	require.NoError(t, path.Switch())

	resp, body = getBody(t, client, url)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "OK", body)
}
