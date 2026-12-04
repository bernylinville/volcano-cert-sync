package volcengine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) (tls.Certificate, string) {
	t.Helper()

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}

	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privKey,
	}, fp
}

func startLocalTLSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls.Listen() error = %v", err)
	}

	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func TestInspectPublicTLSAtExpiredSelfSigned(t *testing.T) {
	now := time.Now()
	cert, wantFP := generateTestCert(t, []string{"gxmc.xy.vsee.tv"}, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	addr := startLocalTLSServer(t, cert)

	if _, err := publicTLSFingerprintAt(t.Context(), "gxmc.xy.vsee.tv", addr, false); err == nil {
		t.Fatal("publicTLSFingerprintAt(strict) = nil error, want TLS verification failure")
	}

	fp, invalid, err := inspectPublicTLSAt(t.Context(), "gxmc.xy.vsee.tv", addr)
	if err != nil {
		t.Fatalf("inspectPublicTLSAt() error = %v", err)
	}
	if !invalid {
		t.Fatal("inspectPublicTLSAt() invalid = false, want true")
	}
	if fp != wantFP {
		t.Fatalf("inspectPublicTLSAt() fp = %q, want %q", fp, wantFP)
	}
}

func TestInspectPublicTLSAtHostnameMismatch(t *testing.T) {
	now := time.Now()
	cert, wantFP := generateTestCert(t, []string{"other.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	addr := startLocalTLSServer(t, cert)

	fp, invalid, err := inspectPublicTLSAt(t.Context(), "gxmc.xy.vsee.tv", addr)
	if err != nil {
		t.Fatalf("inspectPublicTLSAt() error = %v", err)
	}
	if !invalid {
		t.Fatal("inspectPublicTLSAt() invalid = false, want true")
	}
	if fp != wantFP {
		t.Fatalf("inspectPublicTLSAt() fp = %q, want %q", fp, wantFP)
	}
}

func TestInspectPublicTLSAtNetworkErrorPropagates(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	fp, invalid, err := inspectPublicTLSAt(t.Context(), "gxmc.xy.vsee.tv", closedAddr)
	if err == nil {
		t.Fatal("inspectPublicTLSAt() error = nil, want connection error")
	}
	if invalid {
		t.Fatal("inspectPublicTLSAt() invalid = true, want false on non-TLS network error")
	}
	if fp != "" {
		t.Fatalf("inspectPublicTLSAt() fp = %q, want empty", fp)
	}
}

func TestIsTLSVerifyError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "tls CertificateVerificationError",
			err:  &tls.CertificateVerificationError{Err: errors.New("verify failed")},
			want: true,
		},
		{
			name: "x509 CertificateInvalidError",
			err:  x509.CertificateInvalidError{Reason: x509.Expired},
			want: true,
		},
		{
			name: "x509 HostnameError",
			err:  x509.HostnameError{Host: "gxmc.xy.vsee.tv"},
			want: true,
		},
		{
			name: "x509 UnknownAuthorityError",
			err:  x509.UnknownAuthorityError{},
			want: true,
		},
		{
			name: "x509 SystemRootsError",
			err:  x509.SystemRootsError{Err: errors.New("no roots")},
			want: true,
		},
		{
			name: "wrapped verify error",
			err:  fmt.Errorf("dial: %w", x509.CertificateInvalidError{Reason: x509.Expired}),
			want: true,
		},
		{
			name: "non-verify network error",
			err:  net.ErrClosed,
			want: false,
		},
		{
			name: "context deadline exceeded",
			err:  context.DeadlineExceeded,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTLSVerifyError(tc.err); got != tc.want {
				t.Fatalf("isTLSVerifyError(%v) = %t, want %t", tc.err, got, tc.want)
			}
		})
	}
}
