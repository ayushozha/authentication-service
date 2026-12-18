package email

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Ayush10/authentication-service/internal/application"
	"github.com/Ayush10/authentication-service/internal/domain"
)

type brandConfigs struct {
	application.EmailConfigRepository
	clients map[string]*domain.ClientEmailConfig
}

func (c brandConfigs) Get(_ context.Context, id string) (*domain.ClientEmailConfig, error) {
	return c.clients[id], nil
}

func TestEmailBrandIsolationAndEscaping(t *testing.T) {
	crypto, err := NewSecretCrypto(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	key, nonce, err := crypto.Encrypt("test")
	if err != nil {
		t.Fatal(err)
	}
	configs := brandConfigs{clients: map[string]*domain.ClientEmailConfig{
		"anchrix": {FromAddress: "no-reply@updates.anchrix.com", APIKeyCiphertext: key, APIKeyNonce: nonce},
		"other":   {FromAddress: "no-reply@updates.anchrix.com.example.org", APIKeyCiphertext: key, APIKeyNonce: nonce},
	}}
	mailer := NewRouterMailer(configs, crypto, "test", "fallback@example.org", "")
	for _, client := range []string{"anchrix", "other", "fallback"} {
		transport := mailer.transportFor(t.Context(), client)
		for _, name := range []string{"verify_email.html", "password_reset.html", "magic_link.html"} {
			t.Run(client+"/"+name, func(t *testing.T) {
				var buf strings.Builder
				const link = "https://example.org/action?a=1&b=2"
				err := emailTemplates.ExecuteTemplate(&buf, name, map[string]string{
					"LogoURL": transport.logoURL, "DisplayName": "<b>Reader</b>",
					"VerifyURL": link, "ResetURL": link, "MagicURL": link,
				})
				if err != nil {
					t.Fatal(err)
				}
				body := buf.String()
				for _, marker := range []string{"Anchrix", `src="https://anchrix.com/brand/apple-touch-icon.png"`} {
					if strings.Contains(body, marker) != (client == "anchrix") {
						t.Errorf("unexpected branding for %s: %s", client, marker)
					}
				}
				if !strings.Contains(body, `href="https://example.org/action?a=1&amp;b=2"`) {
					t.Error("missing escaped action link")
				}
				if strings.Contains(body, "<b>Reader</b>") || (name != "magic_link.html" && !strings.Contains(body, "&lt;b&gt;Reader&lt;/b&gt;")) {
					t.Error("display name was not safely rendered")
				}
			})
		}
	}
}
