# AWS IAM Policy Verificator (Hybrid Architecture)

This repository implements a **Hybrid Governance Model** for AWS IAM, combining GitOps (Prevention) and Event-Driven Remediation (Detection).

## Architecture
See [ARCHITECTURE.md](ARCHITECTURE.md) for details.

## Directory Structure
- `terraform/`: Infrastructure as Code (the source of truth).
- `policies/opa/`: **Prevention**. Rego rules that validate Terraform plans before they are applied.
- `policies/custodian/`: **Detection**. Cloud Custodian policies that watch for drift and security violations in real-time.

## Prerequisites
- [Terraform](https://www.terraform.io/)
- [OPA (Open Policy Agent)](https://www.openpolicyagent.org/) (specifically `conftest` is recommended for easier CLI usage)
- [Cloud Custodian](https://cloudcustodian.io/)

## Usage

### 1. GitOps / Terraform Validation
Before ensuring code, run OPA checks:
```bash
cd terraform
terraform init
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
conftest test tfplan.json -p ../policies/opa/
```

### 2. Cloud Custodian Deployment
To deploy the reactive policies:
```bash
custodian run --dryrun -s out policies/custodian/security-baseline.yaml
### 3. GitLab CI Integration (For Delegated Teams)
To enforce these policies in your own application repo, include the compliance template in your `.gitlab-ci.yml`:

```yaml
include:
  - project: 'security/aws-iam-policy-verificator'
    file: 'templates/gitlab/compliance.yml'

check_iam_policies:
  extends: .iam_policy_check
  # Ensure you have a job that produces 'tfplan.json' as an artifact
  dependencies:
    - terraform_plan
```
