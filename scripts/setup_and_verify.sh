#!/bin/bash
set -e

echo "=== AWS IAM Policy Verificator Setup & Verify ==="

# Function to check command existence
check_cmd() {
    if ! command -v "$1" &> /dev/null; then
        echo "❌ $1 is not installed."
        return 1
    else
        echo "✅ $1 is found."
        return 0
    fi
}

echo "--- Checking Prerequisites ---"
MISSING_TOOLS=0

if ! check_cmd "terraform"; then
    echo "  -> Install via: https://developer.hashicorp.com/terraform/downloads"
    MISSING_TOOLS=1
fi

if ! check_cmd "conftest"; then
    echo "  -> Install via: https://www.openpolicyagent.org/docs/latest/conftest/"
    MISSING_TOOLS=1
fi

if ! check_cmd "custodian"; then
    echo "  -> Install via: pip install c7n"
    MISSING_TOOLS=1
fi

if [ $MISSING_TOOLS -eq 1 ]; then
    echo "⚠️  Some tools are missing. Please install them and run this script again."
    # Optional: Attempt pip install if only custodian is missing
    # pip install c7n
    exit 1
fi

echo "--- Running Verification ---"

echo "1. Initializing Terraform..."
cd terraform
terraform init -backend=false

echo "2. Validating Terraform configuration..."
terraform validate

echo "3. Generating Terraform Plan..."
# We use a dummy region to avoid needing real AWS creds for basic validation, 
# though 'terraform plan' usually requires creds for state locking unless backend is local.
# check if we can run plan without creds
export AWS_REGION=us-east-1
export AWS_ACCESS_KEY_ID=testing
export AWS_SECRET_ACCESS_KEY=testing
terraform plan -out=tfplan.binary

echo "4. converting Plan to JSON..."
terraform show -json tfplan.binary > tfplan.json

echo "5. Running OPA Policies..."
conftest test tfplan.json -p ../policies/opa/

echo "6. Dry-Run Cloud Custodian..."
cd ..
custodian run --dryrun -s out policies/custodian/security-baseline.yaml

echo "✅ verification Complete!"
