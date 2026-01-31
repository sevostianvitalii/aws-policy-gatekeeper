package main

# Rule: Deny Open SSH/RDP to the world (0.0.0.0/0)
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_security_group"
    resource.change.actions[_] != "delete"

    # Check Ingress rules defined inline
    ingress := resource.change.after.ingress[_]
    is_open_to_world(ingress.cidr_blocks)
    is_management_port(ingress.from_port, ingress.to_port)

    msg := sprintf("Security Group '%s' allows 0.0.0.0/0 on management port %d. Use VPN or SSM.", [resource.name, ingress.from_port])
}

# Check separate aws_security_group_rule resources
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_security_group_rule"
    resource.change.actions[_] != "delete"
    resource.change.after.type == "ingress"

    is_open_to_world(resource.change.after.cidr_blocks)
    is_management_port(resource.change.after.from_port, resource.change.after.to_port)

    msg := sprintf("Security Group Rule '%s' opens management port to the world.", [resource.name])
}

is_open_to_world(cidrs) {
    cidrs[_] == "0.0.0.0/0"
}

is_management_port(from, to) {
    from <= 22
    to >= 22
}
is_management_port(from, to) {
    from <= 3389
    to >= 3389
}

# Rule: Deny use of Default VPC
# We assume that resources must specify a vpc_id, and if they don't, 
# or if they explicitly reference a 'default' one (implementation varies by Terraform usage),
# we flag it. For this rule, we'll mandate that Security Groups must have a VPC ID.
deny[msg] {
    resource := input.resource_changes[_]
    resource.type == "aws_security_group"
    resource.change.actions[_] != "delete"
    
    # In Terraform AWS provider, if vpc_id is null, it goes to Default VPC.
    not resource.change.after.vpc_id

    msg := sprintf("Security Group '%s' is being created in the Default VPC (vpc_id is missing).", [resource.name])
}
