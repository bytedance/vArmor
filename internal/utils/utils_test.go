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
	"testing"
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
