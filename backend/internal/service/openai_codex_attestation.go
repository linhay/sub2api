package service

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/platform/codexattestation"
	"github.com/gin-gonic/gin"
)

const codexOAuthAttestationHeader = "x-oai-attestation"

var codexAttestationMacScreenSizeSums = [...]int{2340, 2426, 2494, 2845}
var codexAttestationWindowsScreenSizeSums = [...]int{3000, 3760, 4000, 4680}
var codexAttestationWindowsScreenScales = [...]float64{1.5, 1.25, 1.0, 1.5}

// applyCodexOAuthAttestation replaces any inbound client attestation with a
// freshly synthesized Desktop-app attestation for ChatGPT OAuth Codex traffic.
// API-key and Agent Identity requests do not use ChatGPT Desktop attestation;
// their header is cleared so an inbound value can never leak upstream.
func (s *OpenAIGatewayService) applyCodexOAuthAttestation(c *gin.Context, account *Account, headers http.Header, osBucket string) {
	if headers == nil {
		return
	}
	headers.Del(codexOAuthAttestationHeader)
	if account == nil || !account.UsesOpenAICodexProtocol() || account.IsOpenAIAgentIdentity() {
		return
	}
	if strings.TrimSpace(osBucket) == "" {
		osBucket = s.codexRequestOSBucket(c, account)
	}
	value, err := codexattestation.BuildHeader(buildCodexOAuthAttestationSignals(account, osBucket))
	if err != nil {
		return
	}
	headers.Set(codexOAuthAttestationHeader, value)
}

func buildCodexOAuthAttestationSignals(account *Account, osBucket string) codexattestation.Signals {
	bucket := normalizeCodexOSBucket(osBucket)
	namespace := ""
	if account != nil {
		namespace = codexAccountIdentityNamespace(account)
		if namespace == "" {
			namespace = fmt.Sprintf("row:%d", account.ID)
		}
	} else {
		namespace = "nil-account"
	}
	seed := "sub2api:codex-attestation:v1:" + namespace + ":os:" + bucket
	profileHash := sha256.Sum256([]byte(seed))
	profile := int(profileHash[0])
	signals := codexattestation.Signals{
		BundleID:      codexattestation.DefaultBundleID,
		SchemaVersion: 1,
		Timezone:      "Asia/Shanghai",
		AppSessionID:  deriveStableUUIDv4(seed + ":app-session"),
	}
	switch bucket {
	case codexOSBucketLinux:
		signals.Platform = "linux"
		return signals
	case codexOSBucketWindows:
		signals.Platform = "win32"
		signals.Locale = "zh-CN"
		signals.PreferredLanguages = []string{"zh-CN", "en-US"}
		if profile%2 == 1 {
			signals.Locale = "en-US"
			signals.PreferredLanguages = []string{"en-US"}
		}
		signals.ScreenSizeSum = codexAttestationWindowsScreenSizeSums[profile%len(codexAttestationWindowsScreenSizeSums)]
		signals.ScreenScale = codexAttestationWindowsScreenScales[profile%len(codexAttestationWindowsScreenScales)]
	default:
		signals.Platform = "darwin"
		signals.Locale = "zh-CN"
		signals.PreferredLanguages = []string{"zh-Hans-CN", "en-US"}
		if profile%2 == 1 {
			signals.Locale = "en-US"
			signals.PreferredLanguages = []string{"en-US"}
		}
		signals.ScreenSizeSum = codexAttestationMacScreenSizeSums[profile%len(codexAttestationMacScreenSizeSums)]
		signals.ScreenScale = 2
	}
	return signals
}
