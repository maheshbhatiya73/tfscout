# A small stack for trying tfscout. It creates one t3.micro instance, one
# Elastic IP, one 1 GB volume and one empty bucket. These can cost money, so run
# "terraform destroy" when you are done.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "region" {
  description = "AWS region for the demo."
  type        = string
  default     = "ap-south-1"
}

variable "enable_lb" {
  description = "Also create a load balancer. It costs more than everything else here."
  type        = bool
  default     = false
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { project = "tfscout-demo" }
  }
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-x86_64"]
  }
}

resource "aws_vpc" "demo" {
  cidr_block = "10.42.0.0/16"
}

resource "aws_internet_gateway" "demo" {
  vpc_id = aws_vpc.demo.id
}

resource "aws_subnet" "demo" {
  count             = 2
  vpc_id            = aws_vpc.demo.id
  cidr_block        = cidrsubnet(aws_vpc.demo.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.available.names[count.index]
}

# Rules written inside the group.
resource "aws_security_group" "inline" {
  name_prefix = "tfscout-inline-"
  description = "tfscout demo, rules inside the group"
  vpc_id      = aws_vpc.demo.id

  ingress {
    description = "HTTPS from the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.demo.cidr_block]
  }
}

# Rules written as separate resources.
resource "aws_security_group" "separate" {
  name_prefix = "tfscout-separate-"
  description = "tfscout demo, separate rules"
  vpc_id      = aws_vpc.demo.id
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id            = aws_security_group.separate.id
  referenced_security_group_id = aws_security_group.inline.id
  ip_protocol                  = "tcp"
  from_port                    = 80
  to_port                      = 80
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.separate.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_instance" "demo" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.demo[0].id
  vpc_security_group_ids = [aws_security_group.inline.id, aws_security_group.separate.id]

  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
  tags = { Name = "tfscout-demo" }
}

resource "aws_ebs_volume" "demo" {
  availability_zone = aws_instance.demo.availability_zone
  size              = 1
  type              = "gp3"
  encrypted         = true
}

resource "aws_volume_attachment" "demo" {
  device_name = "/dev/sdf"
  instance_id = aws_instance.demo.id
  volume_id   = aws_ebs_volume.demo.id
}

resource "aws_eip" "demo" {
  domain     = "vpc"
  depends_on = [aws_internet_gateway.demo]
}

resource "aws_eip_association" "demo" {
  allocation_id = aws_eip.demo.id
  instance_id   = aws_instance.demo.id
}

resource "aws_s3_bucket" "demo" {
  bucket_prefix = "tfscout-demo-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket                  = aws_s3_bucket.demo.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "demo" {
  bucket = aws_s3_bucket.demo.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_lb" "demo" {
  count              = var.enable_lb ? 1 : 0
  name_prefix        = "tfsct-"
  load_balancer_type = "application"
  internal           = true
  security_groups    = [aws_security_group.inline.id]
  subnets            = aws_subnet.demo[*].id
}
