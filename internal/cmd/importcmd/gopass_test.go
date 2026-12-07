package importcmd_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elpasaporte/mudanza/internal/cmd/importcmd"
	"github.com/elpasaporte/mudanza/internal/domain/plan"
	"github.com/elpasaporte/mudanza/internal/infra/gopass"
)

// throwawayStore makes a GPG key and a gopass store that exist only for the
// test, and returns a gopass wrapper that uses them and no config of the
// machine, and the store's directory. The wrapper runs gpg, gpgconf and git
// in the same environment when its first argument names them. It skips the
// test when gopass or gpg is not installed.
func throwawayStore(t *testing.T) (string, string) {
	t.Helper()

	if testing.Short() {
		t.Skip("runs gpg and gopass")
	}

	for _, tool := range []string{"gopass", "gpg", "gpgconf", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}

	// gpg-agent's socket path must stay short, which t.TempDir's may not.
	gnupg, err := os.MkdirTemp("", "mz") //nolint:usetesting // t.TempDir's path is too long for gpg-agent's socket
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	wrapper := filepath.Join(dir, "gopass")
	script := "#!/bin/sh\n" +
		"export GNUPGHOME='" + gnupg + "' GOPASS_HOMEDIR='" + filepath.Join(dir, "home") + "'\n" +
		"export GOPASS_CONFIG_NOSYSTEM=true GOPASS_NO_NOTIFY=true GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1\n" +
		"export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid\n" +
		"export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid\n" +
		"case \"$1\" in gpg|gpgconf|git) exec \"$@\" ;; esac\n" +
		"exec gopass \"$@\"\n"

	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil { //nolint:gosec // the wrapper must be executable
		t.Fatal(err)
	}

	t.Cleanup(func() {
		// Best effort: the agent may be gone already.
		_ = exec.Command(wrapper, "gpgconf", "--kill", "all").Run() //nolint:noctx // see above

		if err := os.RemoveAll(gnupg); err != nil {
			t.Error(err)
		}
	})

	run(t, wrapper, "gpg", "--batch", "--passphrase", "", "--quick-gen-key", "mudanza test <test@example.invalid>",
		"default", "default", "never")

	var fingerprint string

	for line := range strings.Lines(run(t, wrapper, "gpg", "--list-keys", "--with-colons")) {
		if fields := strings.Split(line, ":"); fields[0] == "fpr" {
			fingerprint = fields[9]

			break
		}
	}

	store := filepath.Join(dir, "store")
	run(t, wrapper, "--yes", "init", "--path", store, "--crypto", "gpg", "--storage", "gitfs", fingerprint)

	return wrapper, store
}

func run(t *testing.T, bin string, args ...string) string {
	t.Helper()

	cmd := exec.CommandContext(context.Background(), bin, args...) //nolint:gosec // the test's own gopass wrapper
	cmd.Stdin = strings.NewReader("")

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}

	return string(out)
}

// TestGopass imports into a real gopass store and reads the entries back.
func TestGopass(t *testing.T) {
	t.Parallel()

	wrapper, store := throwawayStore(t)
	runner := gopass.Exec{Binary: wrapper}

	var out bytes.Buffer
	if err := importcmd.Run(t.Context(), options(t, plan.Skip, false), runner, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}

	if got := run(t, wrapper, "show", "--unsafe", "--noparsing", "websites/example.com/alice"); got !=
		"SECRET-1\nurl: https://example.com\nusername: alice\nSECRET note\n" {
		t.Errorf("gopass show = %q", got)
	}

	if got := run(t, wrapper, "show", "--unsafe", "--noparsing", "websites/shop.example/bob"); got !=
		"SECRET-2\nurl: https://shop.example\nusername: bob\n"+
			"otpauth://totp/Shop:bob?secret=JBSWY3DPEHPK3PXP&issuer=Shop\n" {
		t.Errorf("gopass show = %q", got)
	}

	log := run(t, wrapper, "git", "-C", store, "log", "--format=%s")
	if !strings.Contains(log, "Save secret websites/example.com/alice: Insert user supplied password") {
		t.Errorf("git log:\n%s", log)
	}

	// The second import finds both entries and writes nothing.
	out.Reset()

	if err := importcmd.Run(t.Context(), options(t, plan.Skip, false), runner, &out); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "0 created, 0 overwritten, 2 skipped") {
		t.Errorf("second import:\n%s", out.String())
	}
}
