package main

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHelperServer is not a test: TestRun_RegistrationMode runs this binary
// with PSINA_TEST_SERVER set to get the real server in a process of its own.
func TestHelperServer(t *testing.T) {
	if os.Getenv("PSINA_TEST_SERVER") == "" {
		t.Skip("helper process of TestRun_RegistrationMode")
	}
	os.Args = []string{"psina"}
	main()
}

// The setting reaches the service through run(), and the startup log shows it.
func TestRun_RegistrationMode(t *testing.T) {
	tests := []struct {
		name       string
		env        []string
		wantStatus int
		wantLog    string
	}{
		{"unset", nil, http.StatusOK, `"registration":"open"`},
		{"closed", []string{"PSINA_REGISTRATION_MODE=closed"}, http.StatusForbidden, `"registration":"closed"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			port := ln.Addr().(*net.TCPAddr).Port
			require.NoError(t, ln.Close())

			var log bytes.Buffer
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperServer$") // #nosec G204 -- this test binary
			cmd.Env = append(os.Environ(), "PSINA_TEST_SERVER=1", "PSINA_DEV=true", fmt.Sprintf("PSINA_SERVER_PORT=%d", port))
			cmd.Env = append(cmd.Env, tt.env...)
			cmd.Stdout, cmd.Stderr = &log, &log
			require.NoError(t, cmd.Start())
			t.Cleanup(func() { _ = cmd.Process.Kill() })

			url := fmt.Sprintf("http://127.0.0.1:%d", port)
			require.Eventually(t, func() bool {
				resp, err := http.Get(url + "/healthz")
				if err != nil {
					return false
				}
				_ = resp.Body.Close()
				return resp.StatusCode == http.StatusOK
			}, 20*time.Second, 50*time.Millisecond)

			resp, err := http.Post(url+"/auth.v1.AuthService/Register", "application/json",
				strings.NewReader(`{"email":"new@example.com","password":"SecurePassword123!"}`))
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, tt.wantStatus, resp.StatusCode)

			// Wait also ends the writes to log.
			require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
			require.NoError(t, cmd.Wait(), log.String())
			assert.Contains(t, log.String(), tt.wantLog)
		})
	}
}
