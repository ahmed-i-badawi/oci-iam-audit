// Package audit parses exported Oracle Cloud Infrastructure (OCI) IAM policy JSON
// and flags overly broad tenancy, identity, and wildcard compartment permissions.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Rule identifies an OCI IAM policy audit check.
type Rule string

const (
	RuleTenancyManageAllResources Rule = "TenancyManageAllResources"
	RulePrivilegedIAMOutsideAdmin Rule = "PrivilegedIAMOutsideAdmin"
	RuleUnconditionalAnySubject   Rule = "UnconditionalAnySubject"
	RuleWildcardCompartment       Rule = "WildcardCompartment"
)

// Severity describes finding severity.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
)

// Policy represents an OCI IAM policy object with statements.
type Policy struct {
	ID            string   `json:"id,omitempty"`
	Name          string   `json:"name"`
	CompartmentID string   `json:"compartment-id,omitempty"`
	Description   string   `json:"description,omitempty"`
	Statements    []string `json:"statements"`
}

// Options configures the audit rules.
type Options struct {
	AdminGroups []string
	Severity    string
}

// ParseSeverity validates and normalizes a minimum severity filter ("all", "medium", or "high").
func ParseSeverity(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "all", nil
	}
	switch s {
	case "all", "medium", "high":
		return s, nil
	default:
		return "", fmt.Errorf("unsupported severity %q (expected high, medium, or all)", raw)
	}
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	default:
		return 0
	}
}

func meetsSeverity(s Severity, filter string) bool {
	switch filter {
	case "high":
		return severityRank(s) >= severityRank(SeverityHigh)
	case "medium", "all", "":
		return severityRank(s) >= severityRank(SeverityMedium)
	default:
		return true
	}
}

// Finding describes a single risky OCI IAM policy statement.
type Finding struct {
	Rule          Rule     `json:"rule"`
	Severity      Severity `json:"severity"`
	PolicyName    string   `json:"policy_name"`
	PolicyID      string   `json:"policy_id,omitempty"`
	CompartmentID string   `json:"compartment_id,omitempty"`
	StatementIdx  int      `json:"statement_index"`
	Statement     string   `json:"statement"`
	Message       string   `json:"message"`
}

// Report aggregates parsed policy counts and findings.
type Report struct {
	PoliciesChecked   int       `json:"policies_checked"`
	StatementsChecked int       `json:"statements_checked"`
	Findings          []Finding `json:"findings"`
}

// Statement represents a parsed OCI `Allow ...` policy statement.
type Statement struct {
	Raw           string
	SubjectKind   string // "group", "dynamic-group", "service", "any-user", "any-group"
	Subjects      []string
	Verb          string // "inspect", "read", "use", "manage"
	Resources     []string
	LocationKind  string // "tenancy", "compartment"
	LocationValue string // compartment name/path or OCID
	Where         string
}

var (
	allowPattern = regexp.MustCompile(`(?is)^\s*allow\s+(.+?)\s+to\s+(inspect|read|use|manage)\s+(.+?)\s+in\s+(tenancy|compartment\s+.+?)(?:\s+where\s+(.+))?\s*$`)
	whereWildPat = regexp.MustCompile(`(?i)target\.compartment\.(name|id)\s*=\s*['"]?(/\*[^/]*/|\*[^'"]*)`)
)

// ParsePoliciesJSON parses exported OCI CLI policy JSON in list, single-policy,
// array-of-policies, or raw statements[] array formats.
func ParsePoliciesJSON(data []byte) ([]Policy, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("empty input")
	}

	if strings.HasPrefix(trimmed, "[") {
		var policies []Policy
		if err := json.Unmarshal(data, &policies); err == nil && len(policies) > 0 && (policies[0].Name != "" || len(policies[0].Statements) > 0) {
			return normalizePolicyNames(policies), nil
		}
		var rawStmts []string
		if err := json.Unmarshal(data, &rawStmts); err == nil {
			return []Policy{{Name: "<inline>", Statements: rawStmts}}, nil
		}
		if err := json.Unmarshal(data, &policies); err == nil {
			return normalizePolicyNames(policies), nil
		}
		return nil, fmt.Errorf("invalid JSON array: expected policy objects or statement strings")
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &envelope); err == nil && len(envelope.Data) > 0 {
		return ParsePoliciesJSON(envelope.Data)
	}

	var single Policy
	if err := json.Unmarshal(data, &single); err != nil {
		return nil, fmt.Errorf("parse policy JSON: %w", err)
	}
	if len(single.Statements) == 0 && single.Name == "" && single.ID == "" {
		return nil, fmt.Errorf("JSON object does not contain OCI policy fields (statements/data)")
	}
	return normalizePolicyNames([]Policy{single}), nil
}

func normalizePolicyNames(policies []Policy) []Policy {
	for i := range policies {
		if strings.TrimSpace(policies[i].Name) == "" {
			if policies[i].ID != "" {
				policies[i].Name = policies[i].ID
			} else {
				policies[i].Name = fmt.Sprintf("policy-%d", i+1)
			}
		}
	}
	return policies
}

// ParseStatement parses an OCI Allow statement into structured fields.
func ParseStatement(raw string) (Statement, bool) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return Statement{}, false
	}
	m := allowPattern.FindStringSubmatch(cleaned)
	if m == nil {
		return Statement{}, false
	}

	subjKind, subjects := parseSubject(m[1])
	verb := strings.ToLower(strings.TrimSpace(m[2]))
	resources := parseResources(m[3])
	locKind, locVal := parseLocation(m[4])
	whereClause := strings.TrimSpace(m[5])

	return Statement{
		Raw:           cleaned,
		SubjectKind:   subjKind,
		Subjects:      subjects,
		Verb:          verb,
		Resources:     resources,
		LocationKind:  locKind,
		LocationValue: locVal,
		Where:         whereClause,
	}, true
}

func parseSubject(s string) (string, []string) {
	trimmed := strings.TrimSpace(s)
	lower := strings.ToLower(trimmed)

	switch {
	case lower == "any-user":
		return "any-user", []string{"any-user"}
	case lower == "any-group":
		return "any-group", []string{"any-group"}
	case strings.HasPrefix(lower, "dynamic-group "):
		rest := strings.TrimSpace(trimmed[len("dynamic-group "):])
		return "dynamic-group", splitCommaNames(rest)
	case strings.HasPrefix(lower, "group "):
		rest := strings.TrimSpace(trimmed[len("group "):])
		return "group", splitCommaNames(rest)
	case strings.HasPrefix(lower, "service "):
		rest := strings.TrimSpace(trimmed[len("service "):])
		return "service", splitCommaNames(rest)
	default:
		return "unknown", []string{trimmed}
	}
}

func splitCommaNames(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if strings.HasPrefix(strings.ToLower(name), "id ") {
			name = strings.TrimSpace(name[3:])
		}
		// Strip optional identity domain prefix like 'Default'/'Admins' or Default/Admins.
		if idx := strings.LastIndex(name, "/"); idx != -1 && idx+1 < len(name) {
			name = name[idx+1:]
		}
		name = strings.Trim(name, `"'`)
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func parseResources(s string) []string {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		r := strings.ToLower(strings.TrimSpace(p))
		if r != "" {
			out = append(out, r)
		}
	}
	return out
}

func parseLocation(s string) (string, string) {
	trimmed := strings.TrimSpace(s)
	lower := strings.ToLower(trimmed)
	if lower == "tenancy" {
		return "tenancy", "tenancy"
	}
	if strings.HasPrefix(lower, "compartment ") {
		rest := strings.TrimSpace(trimmed[len("compartment "):])
		if strings.HasPrefix(strings.ToLower(rest), "id ") {
			rest = strings.TrimSpace(rest[3:])
		}
		return "compartment", rest
	}
	return lower, trimmed
}

// Audit inspects policies and returns all findings sorted deterministically.
func Audit(policies []Policy, opts Options) Report {
	adminSet := make(map[string]bool)
	if len(opts.AdminGroups) == 0 {
		adminSet["administrators"] = true
	} else {
		for _, g := range opts.AdminGroups {
			g = strings.ToLower(strings.TrimSpace(g))
			if g != "" {
				adminSet[g] = true
			}
		}
	}

	minSeverity, _ := ParseSeverity(opts.Severity)

	report := Report{
		PoliciesChecked: len(policies),
	}

	addFinding := func(f Finding) {
		if meetsSeverity(f.Severity, minSeverity) {
			report.Findings = append(report.Findings, f)
		}
	}

	for _, pol := range policies {
		for idx, rawStmt := range pol.Statements {
			report.StatementsChecked++
			stmt, ok := ParseStatement(rawStmt)
			if !ok {
				continue
			}

			if stmt.Verb == "manage" && hasResource(stmt.Resources, "all-resources") && stmt.LocationKind == "tenancy" {
				addFinding(Finding{
					Rule:          RuleTenancyManageAllResources,
					Severity:      SeverityCritical,
					PolicyName:    pol.Name,
					PolicyID:      pol.ID,
					CompartmentID: pol.CompartmentID,
					StatementIdx:  idx,
					Statement:     stmt.Raw,
					Message:       fmt.Sprintf("grants full tenancy-wide 'manage all-resources' to %s (%s)", stmt.SubjectKind, strings.Join(stmt.Subjects, ", ")),
				})
			}

			if stmt.Verb == "manage" && (hasResource(stmt.Resources, "users") || hasResource(stmt.Resources, "policies")) {
				nonAdmins := nonAdminSubjects(stmt, adminSet)
				if len(nonAdmins) > 0 {
					addFinding(Finding{
						Rule:          RulePrivilegedIAMOutsideAdmin,
						Severity:      SeverityHigh,
						PolicyName:    pol.Name,
						PolicyID:      pol.ID,
						CompartmentID: pol.CompartmentID,
						StatementIdx:  idx,
						Statement:     stmt.Raw,
						Message:       fmt.Sprintf("grants 'manage %s' outside admin groups to: %s", strings.Join(matchedIAMResources(stmt.Resources), "/"), strings.Join(nonAdmins, ", ")),
					})
				}
			}

			if (stmt.SubjectKind == "any-user" || stmt.SubjectKind == "any-group") && stmt.Where == "" {
				addFinding(Finding{
					Rule:          RuleUnconditionalAnySubject,
					Severity:      SeverityHigh,
					PolicyName:    pol.Name,
					PolicyID:      pol.ID,
					CompartmentID: pol.CompartmentID,
					StatementIdx:  idx,
					Statement:     stmt.Raw,
					Message:       fmt.Sprintf("grants access to %s without a 'where' condition", stmt.SubjectKind),
				})
			}

			if hasWildcardCompartment(stmt) {
				addFinding(Finding{
					Rule:          RuleWildcardCompartment,
					Severity:      SeverityMedium,
					PolicyName:    pol.Name,
					PolicyID:      pol.ID,
					CompartmentID: pol.CompartmentID,
					StatementIdx:  idx,
					Statement:     stmt.Raw,
					Message:       "policy uses a wildcard compartment target instead of an explicit compartment",
				})
			}
		}
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.PolicyName != b.PolicyName {
			return a.PolicyName < b.PolicyName
		}
		if a.StatementIdx != b.StatementIdx {
			return a.StatementIdx < b.StatementIdx
		}
		return a.Rule < b.Rule
	})

	return report
}

func hasResource(resources []string, target string) bool {
	for _, r := range resources {
		if r == target {
			return true
		}
	}
	return false
}

func matchedIAMResources(resources []string) []string {
	var matched []string
	for _, r := range resources {
		if r == "users" || r == "policies" {
			matched = append(matched, r)
		}
	}
	return matched
}

func nonAdminSubjects(stmt Statement, adminSet map[string]bool) []string {
	if stmt.SubjectKind != "group" {
		return []string{stmt.SubjectKind + ":" + strings.Join(stmt.Subjects, ",")}
	}
	var nonAdmin []string
	for _, subj := range stmt.Subjects {
		if !adminSet[strings.ToLower(subj)] {
			nonAdmin = append(nonAdmin, subj)
		}
	}
	return nonAdmin
}

func hasWildcardCompartment(stmt Statement) bool {
	if stmt.LocationKind == "compartment" && strings.ContainsAny(stmt.LocationValue, "*?") {
		return true
	}
	if stmt.Where != "" && whereWildPat.MatchString(stmt.Where) {
		return true
	}
	return false
}

// WriteReport renders the report in text, json, or github annotation format.
func WriteReport(w io.Writer, report Report, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "github":
		for _, f := range report.Findings {
			level := "warning"
			if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
				level = "error"
			}
			title := escapeGitHubProperty(fmt.Sprintf("%s (%s)", f.Rule, strings.ToUpper(string(f.Severity))))
			msg := escapeGitHubData(fmt.Sprintf("%s #%d: %s | statement: %s", f.PolicyName, f.StatementIdx+1, f.Message, f.Statement))
			if _, err := fmt.Fprintf(w, "::%s title=%s::%s\n", level, title, msg); err != nil {
				return err
			}
		}
		return nil
	case "text", "":
		if len(report.Findings) == 0 {
			_, err := fmt.Fprintf(w, "OK: 0 findings across %d policies (%d statements)\n",
				report.PoliciesChecked, report.StatementsChecked)
			return err
		}
		for _, f := range report.Findings {
			if _, err := fmt.Fprintf(w, "[%s] %s (%s #%d): %s\n  statement: %s\n",
				strings.ToUpper(string(f.Severity)), f.Rule, f.PolicyName, f.StatementIdx+1, f.Message, f.Statement); err != nil {
				return err
			}
		}
		_, err := fmt.Fprintf(w, "\nSummary: %d finding(s) across %d policies (%d statements)\n",
			len(report.Findings), report.PoliciesChecked, report.StatementsChecked)
		return err
	default:
		return fmt.Errorf("unsupported format %q (expected text, json, or github)", format)
	}
}

func escapeGitHubData(s string) string {
	r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	return r.Replace(s)
}

func escapeGitHubProperty(s string) string {
	r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	return r.Replace(s)
}
