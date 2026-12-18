package application

import (
	"context"
	"testing"
	"time"

	"github.com/Ayush10/authentication-service/internal/domain"
)

func TestAuthServiceIPRateLimits(t *testing.T) {
	client := &domain.Client{ID: "client-a"}
	signup := func(svc *AuthService) error {
		_, _, err := svc.Signup(context.Background(), client, SignupRequest{Email: "ada@example.com", Password: "Correct-Horse-42!"}, "203.0.113.10", "ua", 10, time.Minute, time.Hour)
		return err
	}
	login := func(svc *AuthService) error {
		_, _, err := svc.Login(context.Background(), client, LoginRequest{Email: "ada@example.com", Password: "x"}, "203.0.113.10", "ua", time.Minute, time.Hour)
		return err
	}

	tests := []struct {
		name          string
		signup, login int64
		call          func(*AuthService) error
		wantKey       string
		wantLimit     int64
	}{
		{"signup default", 0, 0, signup, "rate:signup:203.0.113.10", DefaultSignupRateLimitPerIP},
		{"signup configured", 500, 0, signup, "rate:signup:203.0.113.10", 500},
		{"signup negative keeps default", -1, 0, signup, "rate:signup:203.0.113.10", DefaultSignupRateLimitPerIP},
		{"login default", 0, 0, login, "rate:login:203.0.113.10", DefaultLoginRateLimitPerIP},
		{"login configured", 0, 300, login, "rate:login:203.0.113.10", 300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rl := &denyingRateLimiter{}
			svc := NewAuthService(nil, nil, nil, nil, rl)
			svc.SetIPRateLimits(tt.signup, tt.login)

			if err := tt.call(svc); err != domain.ErrRateLimit {
				t.Fatalf("expected ErrRateLimit, got %v", err)
			}
			if rl.key != tt.wantKey || rl.limit != tt.wantLimit {
				t.Fatalf("Allow(%q, %d), want Allow(%q, %d)", rl.key, rl.limit, tt.wantKey, tt.wantLimit)
			}
		})
	}
}

func TestSignupEventScopedToClient(t *testing.T) {
	rl := &denyingRateLimiter{}
	svc := NewAuthService(nil, nil, nil, nil, rl)
	svc.SetIPRateLimits(1200, 0)
	svc.SignupLimitClientSlug = "event"
	for _, tc := range []struct {
		slug, key string
		limit     int64
	}{{"event", "rate:signup:client:one:203.0.113.10", 1200}, {"other", "rate:signup:203.0.113.10", DefaultSignupRateLimitPerIP}} {
		_, _, err := svc.Signup(t.Context(), &domain.Client{ID: "one", Slug: tc.slug}, SignupRequest{Email: "ada@example.com", Password: "Correct-Horse-42!"}, "203.0.113.10", "ua", 10, time.Minute, time.Hour)
		if err != domain.ErrRateLimit || rl.limit != tc.limit || rl.key != tc.key {
			t.Fatalf("unexpected quota for %s: %s %d %v", tc.slug, rl.key, rl.limit, err)
		}
	}
}

type denyingRateLimiter struct {
	key   string
	limit int64
}

func (r *denyingRateLimiter) Allow(ctx context.Context, key string, limit int64, window time.Duration) (bool, int64, error) {
	r.key, r.limit = key, limit
	return false, 0, nil
}
func (r *denyingRateLimiter) IsLocked(ctx context.Context, email string) bool     { return false }
func (r *denyingRateLimiter) RecordFailedLogin(ctx context.Context, email string) {}
func (r *denyingRateLimiter) ClearFailedLogins(ctx context.Context, email string) {}
