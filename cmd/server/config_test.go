package main

import (
	"testing"

	"github.com/Ayush10/authentication-service/internal/application"
)

func TestLoadConfigIPRateLimits(t *testing.T) {
	tests := []struct {
		name       string
		signupEnv  string
		loginEnv   string
		wantSignup int64
		wantLogin  int64
	}{
		{"unset keeps defaults", "", "", application.DefaultSignupRateLimitPerIP, application.DefaultLoginRateLimitPerIP},
		{"env values applied", "500", "300", 500, 300},
		{"non-numeric falls back", "lots", "ten", application.DefaultSignupRateLimitPerIP, application.DefaultLoginRateLimitPerIP},
		{"non-positive falls back", "0", "-5", application.DefaultSignupRateLimitPerIP, application.DefaultLoginRateLimitPerIP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SIGNUP_RATE_LIMIT_PER_IP", tt.signupEnv)
			t.Setenv("LOGIN_RATE_LIMIT_PER_IP", tt.loginEnv)

			cfg := loadConfig()
			if cfg.SignupRateLimitPerIP != tt.wantSignup || cfg.LoginRateLimitPerIP != tt.wantLogin {
				t.Fatalf("got signup=%d login=%d, want signup=%d login=%d", cfg.SignupRateLimitPerIP, cfg.LoginRateLimitPerIP, tt.wantSignup, tt.wantLogin)
			}
		})
	}
}
