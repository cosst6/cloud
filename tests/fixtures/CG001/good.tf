resource "aws_s3_bucket" "site" {
  bucket = "my-site"
}
resource "aws_s3_bucket_acl" "logs" {
  bucket = "logs"
  acl    = "private"
}
