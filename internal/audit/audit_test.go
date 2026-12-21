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

	// With SecAdmins treated as admin, first statement should be clean; second triggers wildcard.
	report := Audit(policies, Options{AdminGroups: []string{"Administrators", "SecAdmins"}})
	if len(report.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(report.Findings), report.Findings)
	}
	if report.Findings[0].Rule != RuleWildcardCompartment {
		t.Fatalf("expected WildcardCompartment, got %s", report.Findings[0].Rule)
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
