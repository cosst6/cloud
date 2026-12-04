resource "aws_db_instance" "db" {
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  storage_encrypted   = true
  publicly_accessible = false
  manage_master_user_password = true
  username = "app"
}
