package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ayush10/authentication-service/internal/domain"
)

func TestSignupQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewAuthHandler(nil, nil, &HandlerConfig{})
		h.signupLine = make(chan struct{}, 1)
		for len(h.signupSlots) < cap(h.signupSlots) {
			h.signupSlots <- struct{}{}
		}
		submit := func(ctx context.Context, w *httptest.ResponseRecorder) {
			ctx = context.WithValue(ctx, clientContextKey, &domain.Client{ID: "test"})
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/auth/signup", strings.NewReader(`{"email":"person@example.org","password":"ValidPass123!"}`))
			h.signup(w, r)
		}
		checkBusy := func(w *httptest.ResponseRecorder) {
			t.Helper()
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
				t.Fatalf("expected retryable overload, got %d %v", w.Code, w.Header())
			}
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		waiting := httptest.NewRecorder()
		go submit(ctx, waiting)
		synctest.Wait()
		if len(h.signupLine) != 1 {
			t.Fatal("first request did not enter the queue")
		}
		full := httptest.NewRecorder()
		start := time.Now()
		submit(t.Context(), full)
		checkBusy(full)
		if time.Since(start) != 0 {
			t.Fatal("a full queue must fail immediately")
		}

		cancel()
		synctest.Wait()
		if len(h.signupLine) != 0 || waiting.Body.Len() != 0 {
			t.Fatal("cancelled signup should leave the queue without a response")
		}

		// The fake clock advances to the queue deadline while all workers remain busy.
		expired := httptest.NewRecorder()
		submit(t.Context(), expired)
		checkBusy(expired)
		if strings.Contains(expired.Body.String(), "signup_busy") {
			t.Fatal("only immediate overload can be replayed")
		}
		if time.Since(start) == 0 {
			t.Fatal("new request should have reused the cancelled request's space")
		}
		if len(h.signupLine) != 0 || len(h.signupSlots) != cap(h.signupSlots) {
			t.Fatal("expired signup leaked queue space or released another request's worker")
		}
	})
}
