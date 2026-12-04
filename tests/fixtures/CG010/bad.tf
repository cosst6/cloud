resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 10
}
resource "aws_db_instance" "db" {
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  storage_encrypted = false
  manage_master_user_password = true
  username = "app"
}
resource "aws_rds_cluster" "c" {
  engine = "aurora-postgresql"
  manage_master_user_password = true
  master_username = "app"
}
resource "aws_instance" "web" {
  ami           = "ami-123"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}
