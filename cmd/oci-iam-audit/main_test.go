package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "policies.json")
	content := `{
  "data": [
    {
      "name": "ci-policy",
      "statements": [
        "Allow group ci-bots to manage users in tenancy",
        "Allow group devs to manage all-resources in tenancy"
      ]
    }
  ]
}`
	if err := os.WriteFile(policyFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run([]string{"--format=json", "--fail-on-issues", policyFile}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "PrivilegedIAMOutsideAdmin") || !strings.Contains(out.String(), "TenancyManageAllResources") {
		t.Fatalf("unexpected CLI output: %s", out.String())
	}

	out.Reset()
	code = run([]string{"--input", "-"}, strings.NewReader(`{"name":"safe","statements":["Allow group NetAdmins to read vcns in compartment prod"]}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit code 0 for clean stdin policy, got %d", code)
	}
	if !strings.Contains(out.String(), "OK: 0 findings") {
		t.Fatalf("expected OK output, got %s", out.String())
	}
}

func TestCLISeverityFlag(t *testing.T) {
	policyJSON := `{"name":"wildcard-only","statements":["Allow group Ops to read instances in compartment dev-*"]}`

	var out, errBuf bytes.Buffer
	code := run([]string{"--severity=high", "--fail-on-issues", "--input", "-"}, strings.NewReader(policyJSON), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit code 0 when medium findings filtered out, got %d: %s", code, out.String())
	}

	out.Reset()
	code = run([]string{"--severity=medium", "--fail-on-issues", "--input", "-"}, strings.NewReader(policyJSON), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1 under --severity=medium, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"--severity=bogus", "--input", "-"}, strings.NewReader(policyJSON), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit code 2 for invalid severity, got %d", code)
	}
}

func TestCLIGitHubFormat(t *testing.T) {
	policyJSON := `{"name":"ci","statements":["Allow any-user to read objects in compartment data","Allow group Ops to use instances in compartment app-*"]}`

	var out, errBuf bytes.Buffer
	code := run([]string{"--format=github", "--fail-on-issues", "--input", "-"}, strings.NewReader(policyJSON), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit code 1, got %d (stderr: %s)", code, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "::error title=UnconditionalAnySubject (HIGH)::") {
		t.Fatalf("expected high finding as ::error, got %q", got)
	}
	if !strings.Contains(got, "::warning title=WildcardCompartment (MEDIUM)::") {
		t.Fatalf("expected medium finding as ::warning, got %q", got)
	}
}
