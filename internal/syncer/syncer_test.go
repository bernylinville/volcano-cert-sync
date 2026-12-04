package syncer

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bernylinville/volcano-cert-sync/internal/cert"
)

func TestSyncDryRunPerformsReadOnlyPlan(t *testing.T) {
	backend := newFakeBackend(map[string][]State{
		"one.example.com": {{CloudFingerprint: "old", PublicFingerprint: "old"}},
	})
	service := Service{
		Backends: map[string]Backend{"dcdn": backend},
		Options:  Options{DryRun: true},
	}

	result, err := service.Sync(context.Background(), testCertificate(), []Target{{Domain: "one.example.com", Type: "dcdn"}})
	if err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if got := result.Targets["one.example.com"]; got != "would-deploy" {
		t.Fatalf("result = %q, want would-deploy", got)
	}
	if backend.preflightCalls != 0 || backend.deployCalls != 0 {
		t.Fatalf("dry run called preflight=%d deploy=%d, want 0/0", backend.preflightCalls, backend.deployCalls)
	}
}

func TestSyncDeploysEachProductGroupOnceAndVerifies(t *testing.T) {
	backend := newFakeBackend(map[string][]State{
		"one.example.com": {
			{CloudFingerprint: "old", PublicFingerprint: "old"},
			{CloudFingerprint: "source", PublicFingerprint: "source"},
		},
		"two.example.com": {
			{CloudFingerprint: "old", PublicFingerprint: "old"},
			{CloudFingerprint: "source", PublicFingerprint: "source"},
		},
	})
	service := Service{
		Backends: map[string]Backend{"dcdn": backend},
		Options: Options{
			PollTimeout: time.Second,
			Sleep: func(context.Context, time.Duration) error {
				return errors.New("unexpected polling sleep")
			},
		},
	}

	result, err := service.Sync(context.Background(), testCertificate(), []Target{
		{Domain: "one.example.com", Type: "dcdn"},
		{Domain: "two.example.com", Type: "dcdn"},
	})
	if err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if backend.preflightCalls != 1 || backend.deployCalls != 1 {
		t.Fatalf("calls preflight=%d deploy=%d, want 1/1", backend.preflightCalls, backend.deployCalls)
	}
	if len(backend.lastDeploy) != 2 {
		t.Fatalf("Deploy() target count = %d, want 2", len(backend.lastDeploy))
	}
	for _, domain := range []string{"one.example.com", "two.example.com"} {
		if got := result.Targets[domain]; got != "synced" {
			t.Fatalf("result for %s = %q, want synced", domain, got)
		}
	}
}

func TestSyncDoesNotDeployWhenPreflightFails(t *testing.T) {
	backend := newFakeBackend(map[string][]State{
		"one.example.com": {{CloudFingerprint: "old", PublicFingerprint: "old"}},
	})
	backend.preflightErr = errors.New("domain is stopped")
	service := Service{Backends: map[string]Backend{"dcdn": backend}}

	result, err := service.Sync(context.Background(), testCertificate(), []Target{{Domain: "one.example.com", Type: "dcdn"}})
	if err == nil {
		t.Fatal("Sync() error = nil, want preflight error")
	}
	if backend.deployCalls != 0 {
		t.Fatalf("Deploy() calls = %d, want 0", backend.deployCalls)
	}
	if got := result.Targets["one.example.com"]; got != "failed" {
		t.Fatalf("result = %q, want failed", got)
	}
}

func TestSyncReportsMissingBackendWithoutBlockingOtherTargets(t *testing.T) {
	backend := newFakeBackend(map[string][]State{
		"one.example.com": {{CloudFingerprint: "source", PublicFingerprint: "source"}},
	})
	service := Service{Backends: map[string]Backend{"dcdn": backend}, Options: Options{DryRun: true}}

	result, err := service.Sync(context.Background(), testCertificate(), []Target{
		{Domain: "one.example.com", Type: "dcdn"},
		{Domain: "two.example.com", Type: "mcdn"},
	})
	if err == nil {
		t.Fatal("Sync() error = nil, want missing backend error")
	}
	if result.Targets["one.example.com"] != "unchanged" || result.Targets["two.example.com"] != "failed" {
		t.Fatalf("result = %#v, want independent target outcomes", result.Targets)
	}
}

func testCertificate() *cert.TLSCert {
	return &cert.TLSCert{
		Leaf:        &x509.Certificate{DNSNames: []string{"*.example.com"}},
		Fingerprint: "source",
	}
}

type fakeBackend struct {
	states         map[string][]State
	positions      map[string]int
	preflightCalls int
	deployCalls    int
	lastDeploy     []Target
	preflightErr   error
	deployErr      error
}

func newFakeBackend(states map[string][]State) *fakeBackend {
	return &fakeBackend{states: states, positions: make(map[string]int)}
}

func (b *fakeBackend) Preflight(_ context.Context, _ []Target) error {
	b.preflightCalls++
	return b.preflightErr
}

func (b *fakeBackend) Inspect(_ context.Context, target Target) (State, error) {
	states, found := b.states[target.Domain]
	if !found || len(states) == 0 {
		return State{}, fmt.Errorf("missing state for %s", target.Domain)
	}
	position := b.positions[target.Domain]
	if position >= len(states) {
		position = len(states) - 1
	}
	b.positions[target.Domain]++
	return states[position], nil
}

func (b *fakeBackend) Deploy(_ context.Context, _ *cert.TLSCert, targets []Target) error {
	b.deployCalls++
	b.lastDeploy = append([]Target(nil), targets...)
	return b.deployErr
}

// uploadingFake adds a Certificate Center upload to a fake backend, standing
// in for the MCDN adapter under the upload-only mode.
type uploadingFake struct {
	fakeBackend
	uploadCalls int
}

func (u *uploadingFake) Upload(_ context.Context, _ *cert.TLSCert) error {
	u.uploadCalls++
	return nil
}

func TestSyncUploadOnlyImportsWithoutDeployingOrVerifying(t *testing.T) {
	backend := &uploadingFake{fakeBackend: *newFakeBackend(map[string][]State{
		"one.example.com": {{CloudFingerprint: "old", PublicFingerprint: "old"}},
	})}
	service := Service{
		Backends: map[string]Backend{"mcdn": backend},
		Options:  Options{UploadOnly: true, Report: func(Event) {}},
	}

	result, err := service.Sync(context.Background(), testCertificate(), []Target{{Domain: "one.example.com", Type: "mcdn"}})
	if err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if got := result.Targets["one.example.com"]; got != "uploaded" {
		t.Fatalf("result = %q, want uploaded", got)
	}
	if backend.uploadCalls != 1 {
		t.Fatalf("Upload() calls = %d, want 1", backend.uploadCalls)
	}
	if backend.preflightCalls != 0 || backend.deployCalls != 0 {
		t.Fatalf("calls preflight=%d deploy=%d, want 0/0", backend.preflightCalls, backend.deployCalls)
	}
}

func TestSyncUploadOnlyFailsForBackendWithoutUpload(t *testing.T) {
	backend := newFakeBackend(map[string][]State{
		"one.example.com": {{CloudFingerprint: "old", PublicFingerprint: "old"}},
	})
	service := Service{
		Backends: map[string]Backend{"dcdn": backend},
		Options:  Options{UploadOnly: true, Report: func(Event) {}},
	}

	result, err := service.Sync(context.Background(), testCertificate(), []Target{{Domain: "one.example.com", Type: "dcdn"}})
	if err == nil {
		t.Fatal("Sync() error = nil, want failure for a non-uploading backend")
	}
	if got := result.Targets["one.example.com"]; got != "failed" {
		t.Fatalf("result = %q, want failed", got)
	}
	if backend.deployCalls != 0 {
		t.Fatalf("Deploy() calls = %d, want 0", backend.deployCalls)
	}
}

func TestSyncRejectsInvalidPublicTLSInDryRunAndVerify(t *testing.T) {
	t.Run("dry run waits instead of matching", func(t *testing.T) {
		backend := newFakeBackend(map[string][]State{
			"one.example.com": {{CloudFingerprint: "source", PublicFingerprint: "source", PublicTLSInvalid: true}},
		})
		service := Service{
			Backends: map[string]Backend{"cdn": backend},
			Options:  Options{DryRun: true},
		}

		result, err := service.Sync(t.Context(), testCertificate(), []Target{{Domain: "one.example.com", Type: "cdn"}})
		if err != nil {
			t.Fatalf("Sync() error = %v", err)
		}
		if got := result.Targets["one.example.com"]; got != "would-wait" {
			t.Fatalf("result = %q, want would-wait", got)
		}
	})

	t.Run("waitForMatch rejects PublicTLSInvalid until cleared", func(t *testing.T) {
		backend := newFakeBackend(map[string][]State{
			"one.example.com": {
				{CloudFingerprint: "old", PublicFingerprint: "old", PublicTLSInvalid: true},
				{CloudFingerprint: "source", PublicFingerprint: "source", PublicTLSInvalid: true},
				{CloudFingerprint: "source", PublicFingerprint: "source", PublicTLSInvalid: false},
			},
		})
		now := time.Unix(1000, 0)
		sleeps := 0
		service := Service{
			Backends: map[string]Backend{"cdn": backend},
			Options: Options{
				PollInterval: time.Second,
				PollTimeout:  5 * time.Second,
				Now:          func() time.Time { return now },
				Sleep: func(_ context.Context, d time.Duration) error {
					sleeps++
					now = now.Add(d)
					return nil
				},
			},
		}

		result, err := service.Sync(t.Context(), testCertificate(), []Target{{Domain: "one.example.com", Type: "cdn"}})
		if err != nil {
			t.Fatalf("Sync() error = %v", err)
		}
		if backend.deployCalls != 1 {
			t.Fatalf("Deploy() calls = %d, want 1", backend.deployCalls)
		}
		if sleeps != 1 {
			t.Fatalf("Sleep calls = %d, want 1 (rejected PublicTLSInvalid=true once)", sleeps)
		}
		if got := result.Targets["one.example.com"]; got != "synced" {
			t.Fatalf("result = %q, want synced", got)
		}
	})

	t.Run("waitForMatch fails if PublicTLSInvalid stays true past deadline", func(t *testing.T) {
		backend := newFakeBackend(map[string][]State{
			"one.example.com": {
				{CloudFingerprint: "source", PublicFingerprint: "source", PublicTLSInvalid: true},
			},
		})
		now := time.Unix(1000, 0)
		service := Service{
			Backends: map[string]Backend{"cdn": backend},
			Options: Options{
				PollInterval: time.Second,
				PollTimeout:  time.Second,
				Now:          func() time.Time { return now },
				Sleep: func(_ context.Context, d time.Duration) error {
					now = now.Add(d)
					return nil
				},
			},
		}

		result, err := service.Sync(t.Context(), testCertificate(), []Target{{Domain: "one.example.com", Type: "cdn"}})
		if err == nil {
			t.Fatal("Sync() error = nil, want timeout error when PublicTLSInvalid remains true")
		}
		if got := result.Targets["one.example.com"]; got != "failed" {
			t.Fatalf("result = %q, want failed", got)
		}
	})
}
