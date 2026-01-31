# AWS IAM Policy Verificator - User Guide

> **Your Safety Net for Cloud Security.**
> This guide explains how to use the automated tools that keep our AWS accounts safe from hackers and mistakes.

---

## 1. What is this tool?
Think of this project as a **two-layer shield** for our cloud environment:

1.  **The Gatekeeper (GitOps Prevention)**: 
    *   *Where it lives*: In your automated Git pipeline.
    *   *What it does*: Checks your proposed changes (Terraform) *before* they are applied. If you try to create an insecure resource (like an open firewall port), the pipeline fails, and the change is rejected.
    *   *Goal*: Stop mistakes from ever reaching the cloud.

2.  **The Watchdog (Cloud Custodian Detection)**:
    *   *Where it lives*: Inside the AWS Cloud itself (running as Lambda functions).
    *   *What it does*: Watches for changes 24/7. If someone bypasses the pipeline and changes a setting manually in the AWS Console ("ClickOps"), the Watchdog detects it instantly and fixes it.
    *   *Goal*: Catch things that slipped through the cracks.

---

## 2. Using "The Gatekeeper" (GitOps)
As a developer, you interact with this layer every day when you open a Merge Request (MR).

### How it works
1.  You write Terraform code to create an S3 bucket or IAM Role.
2.  You push your code and open a Merge Request.
3.  The CI pipeline runs a job called `check_iam_policies`.
4.  This job uses a tool called **OPA (Open Policy Agent)** to scan your plan.

### Common Errors & How to Fix Them

#### ❌ Error: "Policy allows Action: '*', which is forbidden"
**What it means**: You created an IAM Policy that grants full admin access (`Action: *`).
**Why it's blocked**: This allows a hacked user to do *anything* (delete databases, steal data).
**How to fix**: List only the specific permissions you need.
```diff
- Action: "*"
+ Action: [
+   "s3:GetObject",
+   "s3:ListBucket"
+ ]
```

#### ❌ Error: "Security Group allows 0.0.0.0/0 on management port 22"
**What it means**: You opened the SSH port to the entire internet.
**Why it's blocked**: Bots scan for open SSH ports constantly. You will be hacked in minutes.
**How to fix**: Restrict access to your company VPN IP or use AWS Systems Manager (SSM) instead of SSH.

#### ❌ Error: "EBS Volume is not encrypted"
**What it means**: You created a disk drive without encryption.
**Why it's blocked**: If the physical drive is stolen (rare) or leaked, data is visible. Compliance (SOC2) requires this.
**How to fix**:
```hcl
resource "aws_ebs_volume" "example" {
  encrypted = true  # <--- Add this line
}
```

---

## 3. Using "The Watchdog" (Custodian)
You don't "run" this tool manually; it runs itself. However, you will see its effects if you break the rules.

### What happens if I make a manual change?
Example: You log into the AWS Console and verify an S3 bucket is **Private**. Then you manually tick the box "Block all public access: Off".

1.  **Trigger**: AWS sends an event `S3:PutBucketPublicAccessBlock`.
2.  **Detection**: Cloud Custodian sees the bucket is now Public.
3.  **Action**: 
    *   It immediately **Re-applies the Block**.
    *   It sends a Slack alert to `#security-alerts`: *"User alice blocked for making bucket-xyz public."*

### Why did my resource disappear?
If you launch an EC2 instance with a **Public IP**, Custodian might terminate it immediately. We do this to prevent our internal servers from being exposed to the public internet.

---

## 4. How to add these checks to your project
If you are starting a new project, add this to your `.gitlab-ci.yml`:

```yaml
include:
  - project: 'security/aws-iam-policy-verificator'
    file: 'templates/gitlab/compliance.yml'

check_policies:
  extends: .iam_policy_check
  dependencies:
    - terraform_plan  # The job that runs 'terraform plan -out=json'
```

This ensures your project inherits all the security best practices automatically!

---

## 5. Summary of Rules

| Domain | Rule | Prevention (GitOps) | Detection (Live) |
|--------|------|-------------------|------------------|
| **IAM** | No `Action: *` (Admin) | 🛑 Blocked | 🗑️ Policy Deleted |
| **IAM** | MFA for Users | N/A | 🚨 Alert Sent |
| **Network** | No Open SSH/RDP | 🛑 Blocked | 🔒 Rule Revoked |
| **Data** | Encryption Required | 🛑 Blocked | 🚨 Alert Sent |
| **Data** | No Public S3 Buckets | 🛑 Blocked | 🔒 Access Blocked |

---

> **Need Help?**
> Reach out to the Cloud Security Team at `#cloud-sec-help` or file an issue in this repository.
