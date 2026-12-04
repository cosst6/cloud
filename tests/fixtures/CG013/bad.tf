provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAABCDEFGHIJKLMNOP"
}
resource "aws_db_instance" "db" {
  engine            = "mysql"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  username          = "admin"
  password          = "SuperSecret123"
}
