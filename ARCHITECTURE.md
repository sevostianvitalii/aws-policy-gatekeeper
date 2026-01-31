# Architecture: Hybrid IAM Policy Verificator

## Executive Summary
This project implements a **Hybrid Governance Model** for AWS IAM. It combines **Prevention** (GitOps) to stop bad configurations before deployment and **Detection/Remediation** (Cloud Custodian) to catch and fix drift or out-of-band changes.

```mermaid
graph TD
    subgraph "GitOps (Prevention)"
        Dev[Delegated Team] -->|Approves| PR[Pull Request]
        PR -->|Triggers| CI[CI Pipeline]
        CI -->|Runs| TF[Terraform Plan]
        TF -->|Output| JSON[Plan JSON]
        JSON -->|Validated By| OPA[OPA/Rego Policies]
        OPA -->|Pass| Apply[Terraform Apply]
        OPA -->|Fail| Block[Block Merge]
    end

    subgraph "Cloud Custodian (Detection/Remediation)"
        User[ClickOps User] -->|Changes| AWS[AWS Account]
        Apply -->|Changes| AWS
        AWS -->|Event| EB[EventBridge]
        EB -->|Triggers| Lambda[Custodian Lambda]
        Lambda -->|Evaluates| Rules[Custodian YAML Policies]
        Rules -->|Violation?| Remediate[Revoke/Quarantine]
        Rules -->|Compliance?| Log[Audit Log]
    end
```

## Component 1: GitOps (The Gatekeeper)
*   **Tool**: Terraform + OPA (Open Policy Agent)
*   **Role**: Ensures that *planned* changes adhere to security standards.
*   **Workflow**:
    1.  Delegated teams define IAM roles in Terraform.
    2.  CI pipeline generates a plan.
    3.  `conftest` (OPA) checks the plan against `policies/opa/*.rego`.
    4.  If compliant, code is merged and applied.

## Component 2: Cloud Custodian (The Watchdog)
*   **Tool**: Cloud Custodian (c7n)
*   **Role**: Ensures that *existing* state remains compliant, catching "ClickOps" or drift.
*   **Workflow**:
    1.  Deployed as Lambda functions triggered by CloudWatch Events.
    2.  Example: A user creates an IAM Policy with `AdministratorAccess`.
    3.  Custodian detects the `CreatePolicy` event.
    4.  Custodian immediately deletes the policy or detaches it, sending a Slack notification.

## Directory Structure
*   `terraform/`: Infrastructure as Code definitions.
*   `policies/opa/`: Prevention rules (Rego).
*   `policies/custodian/`: Detection/Remediation rules (YAML).
