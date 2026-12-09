# Deliberately bad Terraform for Sift's samples.

provider "aws" {
  region     = "eu-west-1"
  access_key = "deployer-prod"
  secret_key = "q8Zr2LkP0vXw7Nd3Hs9TgB4mYc6Fj1Ue"
}

module "vpc" {
  source = "git::https://github.com/acme/terraform-vpc.git"
}

resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "google_compute_firewall" "ssh" {
  name          = "ssh"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  password            = "hunter2hunter2"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_s3_bucket_acl" "reports" {
  bucket = "acme-reports"
  acl    = "public-read"
}

resource "aws_cloudtrail" "main" {
  name           = "main"
  enable_logging = false
}

data "aws_iam_policy_document" "app" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
