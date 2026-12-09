"""Human-readable singular and plural names for inventory evidence keys."""

from dataclasses import dataclass


@dataclass(frozen=True)
class InventoryLabel:
    singular: str
    plural: str


INVENTORY_LABELS: dict[str, InventoryLabel] = {
    "inventory/regions": InventoryLabel("Enabled region", "Enabled regions"),
    "inventory/ec2_instances": InventoryLabel("EC2 instance", "EC2 instances"),
    "inventory/ec2_vpcs": InventoryLabel("VPC", "VPCs"),
    "inventory/ec2_subnets": InventoryLabel("Subnet", "Subnets"),
    "inventory/ec2_security_groups": InventoryLabel("Security group", "Security groups"),
    "inventory/ec2_network_acls": InventoryLabel("Network ACL", "Network ACLs"),
    "inventory/ec2_route_tables": InventoryLabel("Route table", "Route tables"),
    "inventory/ec2_internet_gateways": InventoryLabel("Internet gateway", "Internet gateways"),
    "inventory/ec2_nat_gateways": InventoryLabel("NAT gateway", "NAT gateways"),
    "inventory/ec2_volumes": InventoryLabel("EBS volume", "EBS volumes"),
    "inventory/ec2_addresses": InventoryLabel("Elastic IP address", "Elastic IP addresses"),
    "inventory/elasticloadbalancingv2_load_balancers": InventoryLabel(
        "Application/network load balancer", "Application/network load balancers"
    ),
    "inventory/elasticloadbalancing_load_balancers": InventoryLabel(
        "Classic load balancer", "Classic load balancers"
    ),
    "inventory/rds_instances": InventoryLabel("RDS instance", "RDS instances"),
    "inventory/rds_clusters": InventoryLabel("RDS cluster", "RDS clusters"),
    "inventory/lambda_functions": InventoryLabel("Lambda function", "Lambda functions"),
    "inventory/ecs_clusters": InventoryLabel("ECS cluster", "ECS clusters"),
    "inventory/eks_clusters": InventoryLabel("EKS cluster", "EKS clusters"),
    "inventory/dynamodb_tables": InventoryLabel("DynamoDB table", "DynamoDB tables"),
    "inventory/sqs_queues": InventoryLabel("SQS queue", "SQS queues"),
    "inventory/sns_topics": InventoryLabel("SNS topic", "SNS topics"),
    "inventory/ecr_repositories": InventoryLabel("ECR repository", "ECR repositories"),
    "inventory/secretsmanager_secrets": InventoryLabel(
        "Secrets Manager secret", "Secrets Manager secrets"
    ),
    "inventory/cloudformation_stacks": InventoryLabel(
        "CloudFormation stack", "CloudFormation stacks"
    ),
    "inventory/apigateway_rest_apis": InventoryLabel(
        "API Gateway REST API", "API Gateway REST APIs"
    ),
    "inventory/apigatewayv2_apis": InventoryLabel("API Gateway HTTP API", "API Gateway HTTP APIs"),
    "inventory/efs_file_systems": InventoryLabel("EFS file system", "EFS file systems"),
    "inventory/s3_buckets": InventoryLabel("S3 bucket", "S3 buckets"),
    "inventory/cloudfront_distributions": InventoryLabel(
        "CloudFront distribution", "CloudFront distributions"
    ),
    "inventory/route53_hosted_zones": InventoryLabel(
        "Route 53 hosted zone", "Route 53 hosted zones"
    ),
}
