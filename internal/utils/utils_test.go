// Copyright 2026 vArmor Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPPostAndGetResponseWithRetry_ResponseLongerThanRequest(t *testing.T) {
	want := "/proc/" + strings.Repeat("x", 4096) + "/status"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(want))
	}))
	defer srv.Close()

	got, err := HTTPPostAndGetResponseWithRetry(strings.TrimPrefix(srv.URL, "http://"), "/api/v1/classify", []byte("/a"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got %d bytes, want %d bytes", len(got), len(want))
	}
}

func TestHTTPPostAndGetResponseWithRetry_ReadFailureReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Promise more bytes than are sent so the client read fails.
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short"))
	}))
	defer srv.Close()

	got, err := HTTPPostAndGetResponseWithRetry(strings.TrimPrefix(srv.URL, "http://"), "/api/v1/classify", []byte("/a"))
	if err == nil {
		t.Fatalf("expected an error, got nil (output %q)", got)
	}
	if got != nil {
		t.Fatalf("expected nil output on failure, got %q", got)
	}
}

func TestHTTPPostAndGetResponseWithRetry_ShortResponseAcrossMultipleReads(t *testing.T) {
	reqBody := []byte("/proc/12345/task/67890/status")
	chunks := []string{"/proc/", "*/task/", "*/status"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Flush each chunk separately so the client sees several reads.
		for _, c := range chunks {
			_, _ = w.Write([]byte(c))
			w.(http.Flusher).Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	defer srv.Close()

	want := strings.Join(chunks, "")
	if len(want) >= len(reqBody) {
		t.Fatalf("test setup: response (%d bytes) must be shorter than request (%d bytes)", len(want), len(reqBody))
	}

	got, err := HTTPPostAndGetResponseWithRetry(strings.TrimPrefix(srv.URL, "http://"), "/api/v1/classify", reqBody)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestHTTPPostAndGetResponseWithRetry_EmptyResponseIsRetried(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if atomic.AddInt32(&calls, 1) > 1 {
			_, _ = w.Write([]byte("/proc/*/status"))
		}
	}))
	defer srv.Close()

	got, err := HTTPPostAndGetResponseWithRetry(strings.TrimPrefix(srv.URL, "http://"), "/api/v1/classify", []byte("/proc/1/status"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != "/proc/*/status" {
		t.Fatalf("got %q, want %q", got, "/proc/*/status")
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("got %d requests, want 2", n)
	}
}

func TestHTTPPostAndGetResponseWithRetry_EmptyResponseReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	got, err := HTTPPostAndGetResponseWithRetry(strings.TrimPrefix(srv.URL, "http://"), "/api/v1/classify", []byte("/proc/1/status"))
	if err == nil {
		t.Fatalf("expected an error, got nil (output %q)", got)
	}
	if got != nil {
		t.Fatalf("expected nil output on failure, got %q", got)
	}
}

func TestHTTPSPostWithRetryAndToken_Unauthorized(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if len(r.Header.Values("Token")) != 1 {
			t.Error("missing report token header")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	err := HTTPSPostWithRetryAndToken(strings.TrimPrefix(srv.URL, "https://"), "/report", nil, true)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401 error after retries, got %v", err)
	}
	if got := calls.Load(); got != retryTimes {
		t.Fatalf("got %d requests, want %d", got, retryTimes)
	}
	// No rotation worker is running. A burst of 401s should leave one
	// pending refresh without blocking any of the attempts.
	select {
	case <-updateChan:
	default:
		t.Fatal("expected a pending token refresh")
	}
}

func TestHTTPSPostWithRetryAndToken_RejectsRedirect(t *testing.T) {
	var redirected atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/report" {
			if len(r.Header.Values("Token")) != 0 {
				t.Error("unexpected token header in local mode")
			}
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
			return
		}
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := HTTPSPostWithRetryAndToken(strings.TrimPrefix(srv.URL, "https://"), "/report", []byte("{}"), false)
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("expected a 307 error, got %v", err)
	}
	if got := redirected.Load(); got != 0 {
		t.Errorf("followed %d redirects, want none", got)
	}
}
