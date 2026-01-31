package main

# Rule: Deny broad "Effective: Allow" with "Action: *"
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_iam_policy"
	
    # Check if we are creating or updating
	resource.change.actions[_] != "delete"

	policy_json := json.unmarshal(resource.change.after.policy)
	statement := policy_json.Statement[_]

	statement.Effect == "Allow"
	statement.Action == "*"
	
	msg := sprintf("Policy '%s' allows Action: '*', which is forbidden.", [resource.name])
}

# Rule: Deny "Resource: *" for sensitive actions (this is a simplified check)
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_iam_policy"
	
    # Check if we are creating or updating
	resource.change.actions[_] != "delete"

	policy_json := json.unmarshal(resource.change.after.policy)
	statement := policy_json.Statement[_]

	statement.Effect == "Allow"
	statement.Resource == "*"
    
    # In a real scenario, you'd check if the Action is sensitive (e.g., s3:*, iam:*)
    # For now, we flag any Allow * on Resource * as risky
	msg := sprintf("Policy '%s' allows Resource: '*', please scope it down.", [resource.name])
}

# Rule: Enforce tags on IAM Roles
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_iam_role"
    
     # Check if we are creating or updating
	resource.change.actions[_] != "delete"

	tags := resource.change.after.tags
    not tags["Owner"]
    
	msg := sprintf("IAM Role '%s' is missing 'Owner' tag.", [resource.name])
}

# Rule: Prevent Privilege Escalation (Star PassRole)
# Prevent giving iam:PassRole on "*" resource, which allows passing ANY role to an EC2 instance
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_iam_policy"
	resource.change.actions[_] != "delete"

	policy_json := json.unmarshal(resource.change.after.policy)
	statement := policy_json.Statement[_]

	statement.Effect == "Allow"
	statement.Action == "iam:PassRole"
	statement.Resource == "*"

	msg := sprintf("Policy '%s' allows 'iam:PassRole' on '*', which is a privilege escalation risk.", [resource.name])
}

# Rule: Prevent Confused Deputy (AssumeRole without ExternalID or SourceAccount)
# When allowing another account to assume a role, you must enforce a condition
deny[msg] {
	resource := input.resource_changes[_]
	resource.type == "aws_iam_role"
	resource.change.actions[_] != "delete"

	assume_policy := json.unmarshal(resource.change.after.assume_role_policy)
	statement := assume_policy.Statement[_]

	statement.Effect == "Allow"
	statement.Action == "sts:AssumeRole"
	
	# Check if Principal is an AWS account (not a Service)
	principal := statement.Principal.AWS
	
	# If Principal is just an ARN string, convert to list for consistent checking
    principals := [principal] | is_string(principal)
    else := principal

    # This is a broad check; in production you'd check if the Account ID is "foreign"
    # Here we just check: If Principal.AWS is present, we expect a Condition
    is_aws_principal(statement.Principal)
    not has_external_trust_condition(statement)

	msg := sprintf("Role '%s' allows cross-account AssumeRole without 'sts:ExternalId' or 'aws:SourceAccount' condition.", [resource.name])
}

is_aws_principal(principal) {
    principal.AWS
}

has_external_trust_condition(statement) {
    statement.Condition.StringEquals["sts:ExternalId"]
}
has_external_trust_condition(statement) {
    statement.Condition.StringLike["sts:ExternalId"]
}
has_external_trust_condition(statement) {
    statement.Condition.StringEquals["aws:SourceAccount"]
}

