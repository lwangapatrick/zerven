package static

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestRuntimeEnvBlocksTokensApiKeysCredentialsAllowsPublishableKeysAndLogsNames(t *testing.T) {
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	collected := CollectPublicEnv("PUBLIC_", []string{
		"PUBLIC_API_URL=https://api.example.com",
		"PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_allow_me_12345",
		"PUBLIC_OAUTH_TOKEN_URL=https://auth.example.com/oauth/token",
		"PUBLIC_API_TOKEN=tok_secret_never_expose_1",
		"PUBLIC_INTERNAL_API_KEY=ak_secret_never_expose_2",
		"PUBLIC_DB_CREDENTIALS=cred_secret_never_expose_3",
		"PUBLIC_CLIENT_SECRET=cs_secret_never_expose_4",
		"PUBLIC_ADMIN_PASSWORD=pw_secret_never_expose_5",
		"PUBLIC_SIGNING_PRIVATE_KEY=pk_secret_never_expose_6",
	})

	for _, blocked := range []string{
		"PUBLIC_API_TOKEN",
		"PUBLIC_INTERNAL_API_KEY",
		"PUBLIC_DB_CREDENTIALS",
		"PUBLIC_CLIENT_SECRET",
		"PUBLIC_ADMIN_PASSWORD",
		"PUBLIC_SIGNING_PRIVATE_KEY",
	} {
		if _, exists := collected[blocked]; exists {
			t.Fatalf("expected sensitive variable %q to be excluded, got %+v", blocked, collected)
		}
	}

	for _, allowed := range []string{
		"PUBLIC_API_URL",
		"PUBLIC_STRIPE_PUBLISHABLE_KEY",
		"PUBLIC_OAUTH_TOKEN_URL",
	} {
		if collected[allowed] == "" {
			t.Fatalf("expected public variable %q to remain allowed, got %+v", allowed, collected)
		}
	}

	logged := logBuf.String()
	wantSummary := "runtime env: exposing 3 variable(s) in browser bundle: PUBLIC_API_URL, PUBLIC_OAUTH_TOKEN_URL, PUBLIC_STRIPE_PUBLISHABLE_KEY"
	if !strings.Contains(logged, wantSummary) {
		t.Fatalf("expected startup audit log %q, got:\n%s", wantSummary, logged)
	}
	for _, secretOrVal := range []string{
		"pk_live_allow_me_12345",
		"tok_secret_never_expose_1",
		"ak_secret_never_expose_2",
		"cred_secret_never_expose_3",
	} {
		if strings.Contains(logged, secretOrVal) {
			t.Fatalf("startup audit log leaked variable value %q:\n%s", secretOrVal, logged)
		}
	}
}
