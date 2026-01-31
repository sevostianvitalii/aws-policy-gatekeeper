package main

# Rule: Enforce EBS Encryption
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_ebs_volume"
    resource.change.actions[_] != "delete"

    not resource.change.after.encrypted

    msg := sprintf("EBS Volume '%s' is not encrypted.", [resource.name])
}

# Rule: Enforce RDS Encryption
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_db_instance"
    resource.change.actions[_] != "delete"

    not resource.change.after.storage_encrypted

    msg := sprintf("RDS Instance '%s' is not encrypted.", [resource.name])
}

# Rule: Enforce S3 Bucket Encryption
# Note: AWS now encrypts by default (SSE-S3), but this ensures it's explicitly handled or prevents 'null' configs if provider is old.
deny[msg] {
    resource := input.data.resource_changes[_]
    resource.type == "aws_s3_bucket"
    resource.change.actions[_] != "delete"

    # This is a basic check. In modern TF, encryption is often a separate resource or block.
    # This rule assumes 'server_side_encryption_configuration' is expected.
    # For robust checking, one might need to check aws_s3_bucket_server_side_encryption_configuration resource.
    # Here we check the separate resource type:
    
    bucket_name := resource.name
    all_resources := input.resource_changes
    
    # Check if there is a corresponding encryption resource
    count([r | r := all_resources[_]; r.type == "aws_s3_bucket_server_side_encryption_configuration"; r.change.after.bucket == resource.change.after.bucket]) == 0
    
    msg := sprintf("S3 Bucket '%s' does not have an explicit 'aws_s3_bucket_server_side_encryption_configuration' resource.", [resource.name])
}
