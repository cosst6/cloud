# The SAME small web app, written with common real-world mistakes.
# Do not deploy this. It exists so cloudgate has something to catch.

provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAEXAMPLEEXAMPLE12" # fake key, pasted "just for testing"
}

resource "aws_kms_key" "app" {
  description = "app data key"
}

resource "aws_s3_bucket" "uploads" {
  bucket = "cloudgate-demo-uploads"
  acl    = "public-read" # "so the frontend can load images"
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket              = aws_s3_bucket.uploads.id
  block_public_acls   = false
  block_public_policy = false
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"] # "temporary, to debug"
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "web" {
  name = "web-server"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "*" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "web" {
  name = "everything"
  role = aws_iam_role.web.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_user" "deployer" {
  name = "deployer"
}

resource "aws_iam_user_policy" "deployer" {
  name = "deploy"
  user = aws_iam_user.deployer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:PassRole", "ec2:RunInstances", "lambda:UpdateFunctionCode", "iam:CreateAccessKey"]
      Resource = "*"
    }]
  })
}

resource "aws_instance" "web" {
  ami           = "ami-03cf127a"
  instance_type = "t3.micro"
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 10
}

resource "aws_db_instance" "app" {
  identifier          = "app-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "app"
  password            = "Password123!"
  publicly_accessible = true
  skip_final_snapshot = true
}

resource "aws_cloudtrail" "main" {
  name           = "main"
  s3_bucket_name = "some-trail-bucket"
}
