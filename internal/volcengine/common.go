// Package volcengine contains small, product-specific adapters around the
// official Volcengine SDK. It deliberately keeps credentials and PEM data out
// of log messages and exposes only reconciliation-safe operations.
package volcengine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	ve "github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/volcengine/volcengine-go-sdk/volcengine/credentials"
	"github.com/volcengine/volcengine-go-sdk/volcengine/session"
)

const defaultRegion = "cn-beijing"

func newSession(accessKey, secretKey string) (*session.Session, error) {
	configuration := ve.NewConfig().
		WithCredentials(credentials.NewStaticCredentials(accessKey, secretKey, "")).
		WithRegion(defaultRegion).
		WithMaxRetries(3)

	sess, err := session.NewSession(configuration)
	if err != nil {
		return nil, fmt.Errorf("create Volcengine SDK session: %w", err)
	}
	return sess, nil
}

func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func stringPointers(values []string) []*string {
	result := make([]*string, 0, len(values))
	for _, value := range values {
		value := value
		result = append(result, &value)
	}
	return result
}

// publicTLSFingerprint returns the SHA-256 hash of the DER leaf presented by
// a normal, verified TLS connection. A failed public verification is surfaced
// as an error instead of being bypassed with InsecureSkipVerify.
func publicTLSFingerprint(ctx context.Context, domain string) (string, error) {
	return publicTLSFingerprintAt(ctx, domain, net.JoinHostPort(domain, "443"), false)
}

// inspectPublicTLS retrieves the edge leaf SHA-256 fingerprint via strict TLS
// verification first. If verification fails due to an x509/TLS certificate
// error (such as an expired or mismatched-SAN edge certificate), it redials
// with InsecureSkipVerify solely to observe the currently served fingerprint
// and marks invalid=true so reconciliation triggers deployment and post-deploy
// verification still enforces strict TLS. Non-certificate network errors
// (DNS/TCP/timeout) remain hard errors.
func inspectPublicTLS(ctx context.Context, domain string) (string, bool, error) {
	return inspectPublicTLSAt(ctx, domain, net.JoinHostPort(domain, "443"))
}

func inspectPublicTLSAt(ctx context.Context, domain, address string) (string, bool, error) {
	fingerprint, err := publicTLSFingerprintAt(ctx, domain, address, false)
	if err == nil {
		return fingerprint, false, nil
	}
	if !isTLSVerifyError(err) {
		return "", false, err
	}

	fingerprint, redialErr := publicTLSFingerprintAt(ctx, domain, address, true)
	if redialErr != nil {
		return "", false, redialErr
	}
	return fingerprint, true, nil
}

func publicTLSFingerprintAt(ctx context.Context, serverName, address string, insecureSkipVerify bool) (string, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         serverName,
			InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // Used only by inspectPublicTLS after strict verification fails with an x509/TLS verify error.
		},
	}

	connection, err := dialer.DialContext(dialCtx, "tcp", address)
	if err != nil {
		return "", fmt.Errorf("verify public TLS for %s: %w", serverName, err)
	}
	defer connection.Close()

	tlsConnection, ok := connection.(*tls.Conn)
	if !ok {
		return "", fmt.Errorf("verify public TLS for %s: unexpected connection type", serverName)
	}
	state := tlsConnection.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", fmt.Errorf("verify public TLS for %s: server presented no certificate", serverName)
	}

	fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
	return hex.EncodeToString(fingerprint[:]), nil
}

func isTLSVerifyError(err error) bool {
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.SystemRootsError](err); ok {
		return true
	}
	return false
}

func normalizedEquals(left, right string) bool {
	normalize := func(value string) string {
		return strings.ToLower(strings.TrimSpace(value))
	}
	return normalize(left) == normalize(right)
}
