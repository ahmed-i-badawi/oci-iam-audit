# oci-iam-audit

Read-only Oracle Cloud Infrastructure (OCI) IAM policy linter that parses exported OCI policy JSON (`statements[]`) and flags overly broad tenancy, identity, and wildcard compartment rules.

```text
$ oci iam policy list --compartment-id "$TENANCY_OCID" --all > policies.json
$ oci-iam-audit policies.json
[CRITICAL] TenancyManageAllResources (legacy-admins #1): grants full tenancy-wide 'manage all-resources' to group (LegacyAdmins)
  statement: Allow group LegacyAdmins to manage all-resources in tenancy
[HIGH] PrivilegedIAMOutsideAdmin (ci-deploy #1): grants 'manage users/policies' outside admin groups to: ci-runners
  statement: Allow group ci-runners to manage policies in compartment production
[MEDIUM] WildcardCompartment (ops-wildcard #1): policy uses a wildcard compartment target instead of an explicit compartment
  statement: Allow group Operators to use instance-family in compartment app-*

Summary: 3 finding(s) across 4 policies (11 statements)
```

## Checks

- `TenancyManageAllResources` (`critical`): Flags `manage all-resources in tenancy` statements so every root-level tenancy grant is explicitly reviewed.
- `PrivilegedIAMOutsideAdmin` (`high`): Flags `manage users` and `manage policies` statements assigned to `any-user`, `any-group`, `dynamic-group`, or groups not listed in `--admin-groups`.
- `UnconditionalAnySubject` (`high`): Flags `any-user` and `any-group` statements that omit a `where` condition.
- `WildcardCompartment` (`medium`): Flags compartment targets containing wildcards (`*` or `?`) in `in compartment <pattern>` or `where target.compartment.name/id` expressions.

## Install

With Go 1.24+:

```sh
go install github.com/ahmed-i-badawi/oci-iam-audit/cmd/oci-iam-audit@latest
```

From a local checkout using `make`:

```sh
make build
sudo install -m 0755 oci-iam-audit /usr/local/bin/oci-iam-audit
```

## Usage

Export policies with the OCI CLI (read-only) and pipe or pass the JSON file:

```sh
oci iam policy list --compartment-id "$OCI_TENANCY_ID" --all | oci-iam-audit -
```

Supported JSON shapes:

- `oci iam policy list` output (`{"data": [{"name": "...", "statements": [...]}]}`)
- `oci iam policy get` output (`{"data": {"name": "...", "statements": [...]}}`)
- A single policy object (`{"name": "...", "statements": [...]}`)
- A JSON array of policy objects or raw statement strings

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--input` | `""` | Path to exported OCI policy JSON file, or `-` for stdin (can also be passed as positional arguments) |
| `--format` | `text` | Output format: `text`, `json`, or `github` |
| `--severity` | `all` | Minimum severity filter: `high` (includes `critical`), `medium`, or `all` |
| `--admin-groups` | `Administrators` | Comma-separated group names permitted to manage `users` and `policies` |
| `--fail-on-issues` | `false` | Exit 1 when any finding is detected |
| `--version` | `false` | Print version and exit |

### CI example

Emit GitHub Actions annotations and fail only on high or critical findings:

```sh
oci-iam-audit --format=github --severity=high --fail-on-issues policies.json
```

## Limitations

- Operates offline on exported JSON files and does not call OCI APIs or resolve group memberships or compartment hierarchies.
- Evaluates `Allow` statements; `Define`, `Endorse`, and `Admit` cross-tenancy statements are skipped.

## License

MIT. See [LICENSE](LICENSE).
