variable "db_password" {
  type      = string
  sensitive = true
}
resource "aws_db_instance" "db" {
  engine            = "mysql"
  instance_class    = "db.t3.micro"
  storage_encrypted = true
  username          = "admin"
  password          = var.db_password
}
