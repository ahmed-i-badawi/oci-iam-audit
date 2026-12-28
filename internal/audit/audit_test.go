package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestParsePoliciesJSONShapes(t *testing.T) {
	listJSON := `{
  "data": [
    {
      "id": "ocid1.policy.oc1..aaa",
      "name": "root-admin-policy",
      "compartment-id": "ocid1.tenancy.oc1..xyz",
      "statements": [
        "Allow group Administrators to manage all-resources in tenancy"
      ]
    }
  ]
}`
	policies, err := ParsePoliciesJSON([]byte(listJSON))
	if err != nil {
		t.Fatalf("list JSON failed: %v", err)
	}
	if len(policies) != 1 || policies[0].Name != "root-admin-policy" {
		t.Fatalf("unexpected policies: %+v", policies)
	}

	rawStmtsJSON := `["Allow group Developers to manage users in tenancy"]`
	policies, err = ParsePoliciesJSON([]byte(rawStmtsJSON))
	if err != nil {
		t.Fatalf("raw statements JSON failed: %v", err)
	}
	if len(policies) != 1 || len(policies[0].Statements) != 1 {
		t.Fatalf("unexpected policies: %+v", policies)
	}
}

func TestAuditRules(t *testing.T) {
	input := `{
  "data": [
    {
      "name": "admin-root",
      "statements": [
        "Allow group Administrators to manage all-resources in tenancy",
        "Allow group Administrators to manage users in tenancy",
        "Allow group NetworkAdmins to manage virtual-network-family in compartment network"
      ]
    },
    {
      "name": "overbroad-dev",
      "statements": [
        "Allow group Developers to manage users in compartment sandbox",
        "Allow dynamic-group ci-runners to manage policies in tenancy",
        "Allow group Operators to use instance-family in compartment app-*",
        "Allow group Auditors to read all-resources in compartment prod where target.compartment.name = /*/",
        "Define tenancy partner as ocid1.tenancy.oc1..partner"
      ]
    }
  ]
}`
	policies, err := ParsePoliciesJSON([]byte(input))
	if err != nil {
		t.Fatalf("ParsePoliciesJSON failed: %v", err)
	}

	report := Audit(policies, Options{AdminGroups: []string{"Administrators"}})
	if report.PoliciesChecked != 2 || report.StatementsChecked != 8 {
		t.Fatalf("unexpected counts: %+v", report)
	}
	if len(report.Findings) != 5 {
		t.Fatalf("expected 5 findings, got %d: %+v", len(report.Findings), report.Findings)
	}

	counts := map[Rule]int{}
	for _, f := range report.Findings {
		counts[f.Rule]++
	}
	if counts[RuleTenancyManageAllResources] != 1 {
		t.Errorf("expected 1 TenancyManageAllResources, got %d", counts[RuleTenancyManageAllResources])
	}
	if counts[RulePrivilegedIAMOutsideAdmin] != 2 {
		t.Errorf("expected 2 PrivilegedIAMOutsideAdmin, got %d", counts[RulePrivilegedIAMOutsideAdmin])
	}
	if counts[RuleWildcardCompartment] != 2 {
		t.Errorf("expected 2 WildcardCompartment, got %d", counts[RuleWildcardCompartment])
	}
}

func TestIdentityDomainGroupAndBraceResources(t *testing.T) {
	input := `{
  "name": "domain-policy",
  "statements": [
    "Allow group 'Default'/'SecAdmins' to manage {users, policies} in tenancy",
    "Allow any-user to inspect all-resources in compartment *"
  ]
}`
	policies, err := ParsePoliciesJSON([]byte(input))
	if err != nil {
		t.Fatalf("ParsePoliciesJSON failed: %v", err)
	}

	// With SecAdmins treated as admin, first statement is clean; second triggers both UnconditionalAnySubject and WildcardCompartment.
	report := Audit(policies, Options{AdminGroups: []string{"Administrators", "SecAdmins"}})
	if len(report.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(report.Findings), report.Findings)
	}
	if report.Findings[0].Rule != RuleUnconditionalAnySubject || report.Findings[1].Rule != RuleWildcardCompartment {
		t.Fatalf("unexpected rules: %+v", report.Findings)
	}
}

func TestUnconditionalAnySubjectRule(t *testing.T) {
	input := `{
  "name": "any-subject-policy",
  "statements": [
    "Allow any-user to read object-family in compartment data",
    "Allow any-group to inspect compartments in tenancy",
    "Allow any-user to manage objects in compartment uploads where request.principal.type = 'service'",
    "Allow any-group to read buckets in tenancy where target.bucket.name = 'public'"
  ]
}`
	policies, err := ParsePoliciesJSON([]byte(input))
	if err != nil {
		t.Fatalf("ParsePoliciesJSON failed: %v", err)
	}

	report := Audit(policies, Options{})
	if len(report.Findings) != 2 {
		t.Fatalf("expected 2 findings for unconditional any-user/any-group, got %d: %+v", len(report.Findings), report.Findings)
	}
	for _, f := range report.Findings {
		if f.Rule != RuleUnconditionalAnySubject || f.Severity != SeverityHigh {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}

func TestSeverityFilter(t *testing.T) {
	policies := []Policy{
		{
			Name: "mixed",
			Statements: []string{
				"Allow group Ops to manage all-resources in tenancy",
				"Allow group Devs to manage users in compartment sandbox",
				"Allow group Readers to read instance-family in compartment app-*",
			},
		},
	}

	all := Audit(policies, Options{Severity: "all"})
	if len(all.Findings) != 3 {
		t.Fatalf("expected 3 findings for all, got %d", len(all.Findings))
	}

	med := Audit(policies, Options{Severity: "medium"})
	if len(med.Findings) != 3 {
		t.Fatalf("expected 3 findings for medium, got %d", len(med.Findings))
	}

	high := Audit(policies, Options{Severity: "high"})
	if len(high.Findings) != 2 {
		t.Fatalf("expected 2 findings (critical + high) for high, got %d: %+v", len(high.Findings), high.Findings)
	}
	for _, f := range high.Findings {
		if f.Severity == SeverityMedium {
			t.Fatalf("did not expect medium finding under --severity=high: %+v", f)
		}
	}

	if _, err := ParseSeverity("invalid"); err == nil {
		t.Fatal("expected error for invalid severity")
	}
}

func TestWriteReportFormats(t *testing.T) {
	report := Report{
		PoliciesChecked:   1,
		StatementsChecked: 1,
		Findings: []Finding{
			{
				Rule:         RuleTenancyManageAllResources,
				Severity:     SeverityCritical,
				PolicyName:   "root",
				StatementIdx: 0,
				Statement:    "Allow group Ops to manage all-resources in tenancy",
				Message:      "broad tenancy access",
			},
		},
	}

	var txt, js bytes.Buffer
	if err := WriteReport(&txt, report, "text"); err != nil {
		t.Fatalf("text format error: %v", err)
	}
	if !strings.Contains(txt.String(), "TenancyManageAllResources") {
		t.Fatalf("unexpected text output: %s", txt.String())
	}

	if err := WriteReport(&js, report, "json"); err != nil {
		t.Fatalf("json format error: %v", err)
	}
	if !strings.Contains(js.String(), `"rule": "TenancyManageAllResources"`) {
		t.Fatalf("unexpected json output: %s", js.String())
	}
}

func TestWriteReportGitHubAnnotations(t *testing.T) {
	report := Report{
		PoliciesChecked:   2,
		StatementsChecked: 2,
		Findings: []Finding{
			{
				Rule:         RuleTenancyManageAllResources,
				Severity:     SeverityCritical,
				PolicyName:   "root",
				StatementIdx: 0,
				Statement:    "Allow group Ops to manage all-resources in tenancy",
				Message:      "broad tenancy access\n100% risky",
			},
			{
				Rule:         RuleWildcardCompartment,
				Severity:     SeverityMedium,
				PolicyName:   "dev",
				StatementIdx: 1,
				Statement:    "Allow group Devs to read instances in compartment dev-*",
				Message:      "wildcard compartment",
			},
		},
	}

	var gh bytes.Buffer
	if err := WriteReport(&gh, report, "github"); err != nil {
		t.Fatalf("github format error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(gh.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 annotation lines, got %d: %q", len(lines), gh.String())
	}
	if !strings.HasPrefix(lines[0], "::error title=TenancyManageAllResources (CRITICAL)::") {
		t.Fatalf("expected ::error line, got %q", lines[0])
	}
	if !strings.Contains(lines[0], "broad tenancy access%0A100%25 risky") {
		t.Fatalf("expected escaped newline and percent, got %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "::warning title=WildcardCompartment (MEDIUM)::") {
		t.Fatalf("expected ::warning line, got %q", lines[1])
	}

	var empty bytes.Buffer
	if err := WriteReport(&empty, Report{}, "github"); err != nil {
		t.Fatalf("empty github format error: %v", err)
	}
	if empty.Len() != 0 {
		t.Fatalf("expected empty output for 0 findings, got %q", empty.String())
	}
}
