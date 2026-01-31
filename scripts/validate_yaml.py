import yaml
import sys

files = [
    ".gitlab-ci.yml",
    "templates/gitlab/compliance.yml",
    "policies/custodian/security-baseline.yaml"
]

has_error = False

print("--- Validating YAML Syntax ---")
for file_path in files:
    try:
        with open(file_path, 'r') as f:
            yaml.safe_load(f)
        print(f"✅ {file_path} is valid YAML")
    except Exception as e:
        print(f"❌ {file_path} failed validation: {e}")
        has_error = True

if has_error:
    sys.exit(1)
else:
    print("All files passed syntax check.")
