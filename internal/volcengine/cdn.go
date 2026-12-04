package volcengine

import (
	"context"
	"fmt"
	"strings"

	"github.com/bernylinville/volcano-cert-sync/internal/cert"
	"github.com/bernylinville/volcano-cert-sync/internal/syncer"
	"github.com/volcengine/volcengine-go-sdk/service/cdn"
	ve "github.com/volcengine/volcengine-go-sdk/volcengine"
)

// CDNBackend reconciles a Certificate Center certificate to standard CDN domains.
type CDNBackend struct {
	client            *cdn.CDN
	certificateCenter *CertCenterClient
	inspectTLS        func(context.Context, string) (string, bool, error)
}

func NewCDNBackend(accessKey, secretKey string, certificateCenter *CertCenterClient) (*CDNBackend, error) {
	if certificateCenter == nil {
		return nil, fmt.Errorf("certificate center client is required for CDN")
	}
	sess, err := newSession(accessKey, secretKey)
	if err != nil {
		return nil, err
	}
	return &CDNBackend{
		client:            cdn.New(sess),
		certificateCenter: certificateCenter,
		inspectTLS:        inspectPublicTLS,
	}, nil
}

func (b *CDNBackend) Preflight(ctx context.Context, targets []syncer.Target) error {
	for _, target := range targets {
		pageNum, pageSize := int64(1), int64(10)
		output, err := b.client.ListCdnDomainsWithContext(ctx, &cdn.ListCdnDomainsInput{
			Domain:     ve.String(target.Domain),
			ExactMatch: ve.Bool(true),
			PageNum:    &pageNum,
			PageSize:   &pageSize,
		})
		if err != nil {
			return fmt.Errorf("CDN ListCdnDomains for %s: %w", target.Domain, err)
		}
		found := false
		for _, item := range output.Data {
			if item != nil && normalizedEquals(stringValue(item.Domain), target.Domain) {
				found = true
				if status := stringValue(item.Status); status != "" && !strings.EqualFold(status, "started") {
					return fmt.Errorf("CDN domain %s is not started (status=%s)", target.Domain, status)
				}
				if item.HTTPS == nil || !*item.HTTPS {
					return fmt.Errorf("CDN domain %s does not have HTTPS enabled", target.Domain)
				}
				break
			}
		}
		if !found {
			return fmt.Errorf("CDN domain %s was not found by an exact lookup", target.Domain)
		}
	}
	return nil
}

func (b *CDNBackend) Inspect(ctx context.Context, target syncer.Target) (syncer.State, error) {
	pageNum, pageSize := int64(1), int64(10)
	configured := true
	output, err := b.client.ListCdnCertInfoWithContext(ctx, &cdn.ListCdnCertInfoInput{
		Configured:       &configured,
		ConfiguredDomain: ve.String(target.Domain),
		PageNum:          &pageNum,
		PageSize:         &pageSize,
	})
	if err != nil {
		return syncer.State{}, fmt.Errorf("CDN ListCdnCertInfo for %s: %w", target.Domain, err)
	}

	state := syncer.State{}
	for _, certificate := range output.CertInfo {
		if !cdnCertMatchesDomain(certificate, target.Domain) {
			continue
		}
		if certificate.CertFingerprint != nil {
			state.CloudFingerprint = stringValue(certificate.CertFingerprint.Sha256)
		}
		break
	}
	publicFingerprint, publicTLSInvalid, err := b.inspectTLS(ctx, target.Domain)
	if err != nil {
		return syncer.State{}, err
	}
	state.PublicFingerprint = publicFingerprint
	state.PublicTLSInvalid = publicTLSInvalid
	return state, nil
}

func cdnCertMatchesDomain(certificate *cdn.CertInfoForListCdnCertInfoOutput, targetDomain string) bool {
	if certificate == nil {
		return false
	}
	for item := range strings.SplitSeq(stringValue(certificate.ConfiguredDomain), ",") {
		if normalizedEquals(item, targetDomain) {
			return true
		}
	}
	for _, detail := range certificate.ConfiguredDomainDetail {
		if detail != nil && normalizedEquals(stringValue(detail.Domain), targetDomain) {
			return true
		}
	}
	return false
}

func (b *CDNBackend) Deploy(ctx context.Context, certificate *cert.TLSCert, targets []syncer.Target) error {
	if len(targets) == 0 {
		return nil
	}
	instanceID, err := b.certificateCenter.ImportCertificate(ctx, certificate)
	if err != nil {
		return err
	}
	domains := make([]string, 0, len(targets))
	for _, target := range targets {
		domains = append(domains, target.Domain)
	}
	return deployCertViaCDNCenter(ctx, b.client, instanceID, domains)
}

// deployCertViaCDNCenter binds an existing certificate (CDN hosting or
// Certificate Center instance) to the given domains through the public CDN
// BatchDeployCert API. MCDN built-in CDN domains share the same acceleration
// platform, so this is also their write path (volcengine support
// confirmation, September 2026).
func deployCertViaCDNCenter(ctx context.Context, client *cdn.CDN, certID string, domains []string) error {
	deployOutput, err := client.BatchDeployCertWithContext(ctx, &cdn.BatchDeployCertInput{
		CertId: ve.String(certID),
		Domain: ve.String(strings.Join(domains, ",")),
	})
	if err != nil {
		return fmt.Errorf("CDN BatchDeployCert: %w", err)
	}
	for _, result := range deployOutput.DeployResult {
		if result != nil && strings.EqualFold(stringValue(result.Status), "fail") {
			return fmt.Errorf("CDN BatchDeployCert failed for %s: %s", stringValue(result.Domain), stringValue(result.ErrorMsg))
		}
	}
	return nil
}
