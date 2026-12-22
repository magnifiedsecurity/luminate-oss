package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func scriptFixture(t *testing.T, names ...string) string {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is unavailable")
	}
	dir := t.TempDir()
	for _, name := range names {
		contents, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestInstallSelectedServicesAndFailureStatus(t *testing.T) {
	for _, service := range []string{"dashboard", "gateway", "all", "build_failure"} {
		t.Run(service, func(t *testing.T) {
			dir := scriptFixture(t, "install.sh", "docker-compose.yml")
			mock := "#!/usr/bin/env bash\nset -eu\nprintf '%s %s\\n' \"${0##*/}\" \"$*\" >> \"$LUMINATE_TEST_COMMAND_LOG\"\nif [[ \" $* \" == *' build '* && \"${LUMINATE_TEST_FAIL_BUILD:-0}\" == 1 ]]; then exit 9; fi\nexit 0\n"
			for _, name := range []string{"docker", "curl"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(mock), 0700); err != nil {
					t.Fatal(err)
				}
			}
			selected := service
			if service == "build_failure" {
				selected = "dashboard"
			}
			if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("LUMINATE_UI_BIND_HOST=10.20.30.40\nLUMINATE_UI_COOKIE_SECURE=true\n"), 0600); err != nil {
				t.Fatal(err)
			}
			command := exec.Command("bash", filepath.Join(dir, "install.sh"), "--route", "openai=https://provider.invalid", "--token", "test-token", "--ui-password", "test-password", selected)
			command.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "LUMINATE_TEST_COMMAND_LOG="+filepath.Join(dir, "commands.log"))
			if service == "gateway" {
				command.Env = append(command.Env, "LUMINATE_REQUIRE_USER_TOKEN=true")
			}
			if service == "build_failure" {
				command.Env = append(command.Env, "LUMINATE_TEST_FAIL_BUILD=1")
			}
			output, err := command.CombinedOutput()
			if service == "build_failure" {
				if err == nil || strings.Contains(string(output), "Luminate is deployed.") {
					t.Fatalf("build failure was ignored: %v, %s", err, output)
				}
				return
			}
			if err != nil {
				t.Fatalf("install %s failed: %v\n%s", service, err, output)
			}
			log, err := os.ReadFile(filepath.Join(dir, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			want := "up -d --no-build " + selected
			if selected == "all" {
				want = "up -d --no-build gateway dashboard"
			}
			if !strings.Contains(string(log), want) {
				t.Fatalf("wrong services started: %s", log)
			}
			if selected != "gateway" && !strings.Contains(string(log), "http://10.20.30.40:9090/healthz") {
				t.Fatalf("dashboard health check did not use its private binding: %s", log)
			}
			env, err := os.ReadFile(filepath.Join(dir, ".env"))
			if err != nil || !strings.Contains(string(env), "LUMINATE_UI_BIND_HOST=10.20.30.40") || !strings.Contains(string(env), "LUMINATE_UI_COOKIE_SECURE=true") {
				t.Fatalf("installer lost dashboard network/cookie settings: %v", err)
			}
			if service == "gateway" && (!strings.Contains(string(env), "LUMINATE_REQUIRE_USER_TOKEN='true'") || !strings.Contains(string(output), "Personal tokens only")) {
				t.Fatal("installer did not persist or report personal token mode")
			}
			info, err := os.Stat(filepath.Join(dir, ".env"))
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatalf("unsafe .env permissions: %v, %v", info, err)
			}
		})
	}
}

func TestClientClaudeOnlyCompletesAndUninstalls(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is unavailable")
	}
	dir := scriptFixture(t, "client.sh")
	settings := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settings, []byte(`{"theme":"dark"}`), 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("bash", filepath.Join(dir, "client.sh"), "--settings", settings, "--url", "http://127.0.0.1:7080", "--token", "test-token", "claude")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Claude-only configuration: %v\n%s", err, output)
	}
	contents, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	var configured map[string]any
	if err := json.Unmarshal(contents, &configured); err != nil {
		t.Fatal(err)
	}
	if configured["theme"] != "dark" || !strings.Contains(string(contents), "http://127.0.0.1:7080/anthropic") {
		t.Fatalf("unrelated settings lost or provider URL missing: %s", contents)
	}
	command = exec.Command("bash", filepath.Join(dir, "client.sh"), "--settings", settings, "--uninstall", "claude")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Claude-only uninstall: %v\n%s", err, output)
	}
	contents, err = os.ReadFile(settings)
	if err != nil || strings.Contains(string(contents), "test-token") || !strings.Contains(string(contents), "dark") {
		t.Fatalf("uninstall did not preserve unrelated settings: %v, %s", err, contents)
	}
}

func TestClientPrivateBackupsAndCodexName(t *testing.T) {
	dir := scriptFixture(t, "client.sh")
	config := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(config, []byte("model = \"example\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		cmd := exec.Command("bash", filepath.Join(dir, "client.sh"), "--url", "http://127.0.0.1:7080", "--token", "test-token", "codex")
		cmd.Env = append(os.Environ(), "CODEX_HOME="+dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("configure Codex: %v\n%s", err, output)
		}
	}
	data, err := os.ReadFile(config)
	if err != nil || strings.Count(string(data), `name = "Luminate"`) != 1 {
		t.Fatalf("unexpected Codex gateway name: %v", err)
	}
	backups, err := filepath.Glob(config + ".bak.*")
	if err != nil || len(backups) != 2 {
		t.Fatalf("expected distinct backups: %v, %v", backups, err)
	}
	for _, path := range append(backups, config) {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Errorf("unsafe client file permissions: %v, %v", info, err)
		}
	}
}

func TestPersonalTokenClientAndServerSettings(t *testing.T) {
	dir := scriptFixture(t, "install.sh", "docker-compose.yml", "client.sh")
	server := exec.Command("bash", filepath.Join(dir, "install.sh"), "--route", "demo=https://provider.invalid", "gateway")
	server.Env = append(os.Environ(), "LUMINATE_AUTH_TOKEN=lum_pat_fixture")
	if output, err := server.CombinedOutput(); err == nil || !strings.Contains(string(output), "use personal tokens with client.sh") {
		t.Fatal("installer must reject personal credentials before writing server settings")
	}
	if _, err := os.Stat(filepath.Join(dir, ".env")); !os.IsNotExist(err) {
		t.Fatal("unexpected server settings file")
	}

	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("LUMINATE_REQUIRE_USER_TOKEN=true\nLUMINATE_AUTH_TOKEN=shared-fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, "settings.json")
	configure := func(value string) error {
		client := exec.Command("bash", filepath.Join(dir, "client.sh"), "--settings", settings, "claude")
		client.Env = append(os.Environ(), "LUMINATE_AUTH_TOKEN="+value, "LUMINATE_REQUIRE_USER_TOKEN=")
		return client.Run()
	}
	if err := configure(""); err == nil {
		t.Fatal("client must not fall back to a disabled shared token")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is unavailable")
	}
	if err := configure("lum_pat_fixture"); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(settings)
	if err != nil || !strings.Contains(string(config), "Bearer lum_pat_fixture") || strings.Contains(string(config), "shared-fixture") {
		t.Fatal("client must use personal token supplied through environment")
	}
}
