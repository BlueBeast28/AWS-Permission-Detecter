"""Read-only AWS IAM collectors.

Collectors only call List*/Get* IAM APIs and sts:GetCallerIdentity. They never
create, modify or delete IAM resources and never record credentials.
"""
