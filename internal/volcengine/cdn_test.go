package volcengine

import (
	"testing"

	"github.com/volcengine/volcengine-go-sdk/service/cdn"
)

func TestNewCDNBackendRequiresCertCenter(t *testing.T) {
	if _, err := NewCDNBackend("ak", "sk", nil); err == nil {
		t.Fatal("NewCDNBackend(nil) = nil error, want error")
	}
}

func TestCDNCertMatchesDomain(t *testing.T) {
	cases := []struct {
		name         string
		certificate  *cdn.CertInfoForListCdnCertInfoOutput
		targetDomain string
		want         bool
	}{
		{
			name:         "nil certificate",
			certificate:  nil,
			targetDomain: "cqtc.xy.vsee.tv",
			want:         false,
		},
		{
			name: "exact ConfiguredDomain",
			certificate: &cdn.CertInfoForListCdnCertInfoOutput{
				ConfiguredDomain: new("cqtc.xy.vsee.tv"),
			},
			targetDomain: "cqtc.xy.vsee.tv",
			want:         true,
		},
		{
			name: "comma-separated ConfiguredDomain with whitespace and case",
			certificate: &cdn.CertInfoForListCdnCertInfoOutput{
				ConfiguredDomain: new("other.xy.vsee.tv, CQTC.XY.VSEE.TV "),
			},
			targetDomain: "cqtc.xy.vsee.tv",
			want:         true,
		},
		{
			name: "ConfiguredDomain substring does not falsely match",
			certificate: &cdn.CertInfoForListCdnCertInfoOutput{
				ConfiguredDomain: new("sub.cqtc.xy.vsee.tv"),
			},
			targetDomain: "cqtc.xy.vsee.tv",
			want:         false,
		},
		{
			name: "ConfiguredDomainDetail match when ConfiguredDomain omits target",
			certificate: &cdn.CertInfoForListCdnCertInfoOutput{
				ConfiguredDomain: new("primary.xy.vsee.tv"),
				ConfiguredDomainDetail: []*cdn.ConfiguredDomainDetailForListCdnCertInfoOutput{
					nil,
					{Domain: new("cqtc.xy.vsee.tv"), Type: new("cdn")},
				},
			},
			targetDomain: "cqtc.xy.vsee.tv",
			want:         true,
		},
		{
			name: "no match in ConfiguredDomain or ConfiguredDomainDetail",
			certificate: &cdn.CertInfoForListCdnCertInfoOutput{
				ConfiguredDomain: new("a.xy.vsee.tv,b.xy.vsee.tv"),
				ConfiguredDomainDetail: []*cdn.ConfiguredDomainDetailForListCdnCertInfoOutput{
					{Domain: new("c.xy.vsee.tv")},
				},
			},
			targetDomain: "cqtc.xy.vsee.tv",
			want:         false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cdnCertMatchesDomain(tc.certificate, tc.targetDomain); got != tc.want {
				t.Fatalf("cdnCertMatchesDomain(%q) = %t, want %t", tc.targetDomain, got, tc.want)
			}
		})
	}
}
