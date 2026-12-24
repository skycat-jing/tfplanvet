# tfplanvet

Static review of a Terraform plan JSON. Run it on the output of
`terraform show -json tfplan` before `terraform apply` and it points at the
changes that deserve a second look: resources about to be destroyed or
replaced, ingress opened to the whole internet, wildcard IAM, public buckets,
unencrypted or unbacked databases, and literal secrets that ended up in the
plan.

It reads the plan file only. Nothing is applied, no cloud API is called, and
it uses the standard library alone.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `delete-resource` | medium | A resource will be destroyed. |
| `replace-resource` | medium | A resource will be replaced (delete then create). |
| `replace-stateful` | high | A stateful resource (database, bucket, volume, ...) will be replaced and its data is lost. |
| `delete-stateful` | high | A stateful resource will be destroyed. |
| `ingress-world-open` | high | Security group ingress open to `0.0.0.0/0` or `::/0` on anything other than 80/443. |
| `ingress-world-open-web` | medium | Ingress open to the internet, limited to port 80 and/or 443. |
| `s3-public-acl` | high | Bucket ACL is `public-read` or `public-read-write`. |
| `s3-public-access-block-disabled` | high | One or more public access block flags are `false`. |
| `s3-policy-principal-wildcard` | high | Bucket policy allows `Principal: *` with no Condition. |
| `iam-wildcard-admin` | high | IAM policy allows `Action: *` on `Resource: *`. |
| `iam-wildcard-action` | medium | IAM policy allows `Action: *` on specific resources. |
| `iam-admin-attachment` | high | `AdministratorAccess` or `PowerUserAccess` is attached. |
| `db-publicly-accessible` | high | RDS or Redshift instance is publicly accessible. |
| `storage-unencrypted` | medium | Database or EBS volume has encryption disabled. |
| `db-skip-final-snapshot` | medium | `skip_final_snapshot = true` on an RDS instance. |
| `db-no-backups` | medium | `backup_retention_period = 0` on an RDS instance. |
| `kms-key-rotation-off` | low | KMS key rotation is not enabled. |
| `secret-in-plan` | high | Lambda or ECS environment variable with a secret-like name holds a literal value. |

Which resource types each rule covers:

- Ingress: `aws_security_group`, `aws_security_group_rule` (ingress only),
  `aws_vpc_security_group_ingress_rule`.
- S3: `aws_s3_bucket`, `aws_s3_bucket_acl`, `aws_s3_bucket_public_access_block`,
  `aws_s3_bucket_policy`.
- IAM: `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`,
  `aws_iam_group_policy`, `aws_iam_policy_document`, and the four
  `*_policy_attachment` resources.
- Databases: `aws_db_instance`, `aws_rds_cluster`, `aws_redshift_cluster`,
  `aws_ebs_volume`.
- Secrets: `aws_lambda_function` environment, `aws_ecs_task_definition`
  container environment.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m tfplanvet --help
```

## Usage

```console
$ terraform show -json tfplan > plan.json
$ tfplanvet plan.json
$ tfplanvet plan.json --format json
$ tfplanvet plan.json --fail-on medium
```

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`, so low findings alone do not break a pipeline.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` the file could not be read or is not a Terraform plan JSON.

## Example

`examples/plan.json` holds six resource changes. Running the tool:

```console
$ PYTHONPATH=src python3 -m tfplanvet examples/plan.json --fail-on never
```

```

aws_db_instance.main
  HIGH db-publicly-accessible
       database is publicly accessible
       attribute: publicly_accessible
  MED  db-no-backups
       automated backups are disabled (backup_retention_period = 0)
       attribute: backup_retention_period
  MED  db-skip-final-snapshot
       final snapshot is skipped when the database is deleted
       attribute: skip_final_snapshot
  MED  storage-unencrypted
       database storage encryption is disabled
       attribute: storage_encrypted

aws_ebs_volume.old
  HIGH delete-stateful
       aws_ebs_volume will be destroyed; state in it is not recoverable

aws_iam_role_policy.deploy
  HIGH iam-wildcard-admin
       policy allows Action * on Resource *

aws_lambda_function.api
  HIGH secret-in-plan
       environment variable DB_PASSWORD holds a literal secret in the plan
       attribute: environment.DB_PASSWORD

aws_s3_bucket.logs
  HIGH s3-public-acl
       bucket ACL is public-read; anyone can read the bucket
       attribute: acl

aws_security_group.web
  HIGH ingress-world-open
       ingress is open to 0.0.0.0/0 on port 22
       attribute: ingress
  MED  ingress-world-open-web
       ingress is open to the internet on port 443
       attribute: ingress

summary: 6 high, 4 medium, 0 low in 6 resource change(s)
```

The same run without `--fail-on never` exits `1` because of the `high` findings.

`examples/clean.json` is a plan with private ingress, a rotating KMS key and a
locked-down bucket:

```console
$ PYTHONPATH=src python3 -m tfplanvet examples/clean.json
tfplanvet: no findings in 3 resource change(s)
```

JSON output:

```json
{
  "changes_scanned": 6,
  "summary": {
    "high": 6,
    "medium": 4,
    "low": 0
  },
  "findings": [
    {
      "rule": "db-publicly-accessible",
      "severity": "high",
      "message": "database is publicly accessible",
      "address": "aws_db_instance.main",
      "attribute": "publicly_accessible"
    }
  ]
}
```

## How it reads a plan

- `resource_changes[].change.actions` decides the lifecycle rule: `no-op` and
  `read` are skipped, `["delete"]` is a delete, `["delete", "create"]` is a
  replace, and anything else is evaluated on the `after` state.
- A deleted resource is checked against its `before` state; other changes use
  `after`.
- A Terraform block written as a list of one object (`ingress: [{...}]`) is
  read as that object.
- IAM and bucket policy documents are accepted both as JSON strings and as
  already-parsed objects.
- A secret value that is a `{{resolve:...}}` reference or an ARN is not
  reported, and the value itself is never printed; only the variable name is.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
