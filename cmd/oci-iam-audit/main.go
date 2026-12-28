package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ahmed-i-badawi/oci-iam-audit/internal/audit"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("oci-iam-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var inputPath string
	var format string
	var severity string
	var adminGroups string
	var failOnIssues bool
	var showVersion bool

	fs.StringVar(&inputPath, "input", "", "path to exported OCI IAM policy JSON file (or - for stdin)")
	fs.StringVar(&format, "format", "text", "output format: text, json, or github")
	fs.StringVar(&severity, "severity", "all", "minimum severity filter: high, medium, or all")
	fs.StringVar(&adminGroups, "admin-groups", "Administrators", "comma-separated group names permitted to manage users/policies")
	fs.BoolVar(&failOnIssues, "fail-on-issues", false, "exit 1 when findings are detected")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if showVersion {
		fmt.Fprintf(stdout, "oci-iam-audit v%s\n", version)
		return 0
	}

	normalizedSeverity, err := audit.ParseSeverity(severity)
	if err != nil {
		fmt.Fprintf(stderr, "invalid severity: %v\n", err)
		return 2
	}

	files := fs.Args()
	if inputPath != "" {
		files = append([]string{inputPath}, files...)
	}
	if len(files) == 0 {
		fmt.Fprintln(stderr, "usage: oci-iam-audit [--format=text|json|github] [--severity=high|medium|all] [--admin-groups=Administrators] [--fail-on-issues] <policy.json>")
		return 2
	}

	var allPolicies []audit.Policy
	for _, f := range files {
		data, err := readSource(f, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "read %s: %v\n", f, err)
			return 2
		}
		policies, err := audit.ParsePoliciesJSON(data)
		if err != nil {
			fmt.Fprintf(stderr, "parse %s: %v\n", f, err)
			return 2
		}
		allPolicies = append(allPolicies, policies...)
	}

	groups := splitGroups(adminGroups)
	report := audit.Audit(allPolicies, audit.Options{
		AdminGroups: groups,
		Severity:    normalizedSeverity,
	})
	if err := audit.WriteReport(stdout, report, format); err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return 2
	}

	if failOnIssues && len(report.Findings) > 0 {
		return 1
	}
	return 0
}

func readSource(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

func splitGroups(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if g := strings.TrimSpace(p); g != "" {
			out = append(out, g)
		}
	}
	return out
}
