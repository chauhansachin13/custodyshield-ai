# CustodyShield AI — AWS Production Infrastructure (Terraform)
# Provisions isolated VPC, KMS-encrypted RDS PostgreSQL, S3 Governance Lake,
# Least-Privilege IAM Role, ECS Fargate AI/Gateway Cluster, and CloudWatch Alerts.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type    = string
  default = "prod"
}

resource "aws_kms_key" "custody_kms" {
  description             = "KMS key for CustodyShield RDS, S3 telemetry, and secrets encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_vpc" "custody_vpc" {
  cidr_block           = "10.40.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags = {
    Name        = "custodyshield-${var.environment}-vpc"
    Compliance  = "NIST-800-53"
  }
}

resource "aws_subnet" "private_a" {
  vpc_id                  = aws_vpc.custody_vpc.id
  cidr_block              = "10.40.10.0/24"
  availability_zone       = "${var.aws_region}a"
  map_public_ip_on_launch = false
}

resource "aws_subnet" "private_b" {
  vpc_id                  = aws_vpc.custody_vpc.id
  cidr_block              = "10.40.11.0/24"
  availability_zone       = "${var.aws_region}b"
  map_public_ip_on_launch = false
}

resource "aws_s3_bucket" "governance_lake" {
  bucket = "custodyshield-governance-lake-${var.environment}"
}

resource "aws_s3_bucket_public_access_block" "governance_lake_block" {
  bucket                  = aws_s3_bucket.governance_lake.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "governance_lake_sse" {
  bucket = aws_s3_bucket.governance_lake.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.custody_kms.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_security_group" "rds_sg" {
  name        = "custodyshield-rds-sg"
  description = "Allow PostgreSQL strictly from private ECS service subnet"
  vpc_id      = aws_vpc.custody_vpc.id

  ingress {
    description = "Postgres from private subnets"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.40.10.0/24", "10.40.11.0/24"]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.40.0.0/16"]
  }
}

resource "aws_db_subnet_group" "custody_db_subnets" {
  name       = "custodyshield-db-subnets"
  subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
}

resource "aws_db_instance" "custody_postgres" {
  identifier             = "custodyshield-${var.environment}-pg16"
  engine                 = "postgres"
  engine_version         = "16.4"
  instance_class         = "db.r6g.large"
  allocated_storage      = 100
  storage_encrypted      = true
  kms_key_id             = aws_kms_key.custody_kms.arn
  db_name                = "custodyshield"
  username               = "custody_app"
  manage_master_user_password = true
  publicly_accessible    = false
  multi_az               = true
  backup_retention_period = 14
  db_subnet_group_name   = aws_db_subnet_group.custody_db_subnets.name
  vpc_security_group_ids = [aws_security_group.rds_sg.id]
  skip_final_snapshot    = false
}

# Least-privilege IAM role for AI Engine & MLOps workers (zero wildcards)
resource "aws_iam_role" "ai_engine_task_role" {
  name = "custodyshield-ai-engine-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "ai_engine_least_privilege" {
  name = "custodyshield-ai-engine-scoped-policy"
  role = aws_iam_role.ai_engine_task_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.governance_lake.arn, "${aws_s3_bucket.governance_lake.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = [aws_kms_key.custody_kms.arn]
      }
    ]
  })
}

resource "aws_ecs_cluster" "custody_cluster" {
  name = "custodyshield-${var.environment}-cluster"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "ai_engine_logs" {
  name              = "/ecs/custodyshield/${var.environment}/ai-engine"
  retention_in_days = 90
  kms_key_id        = aws_kms_key.custody_kms.arn
}
