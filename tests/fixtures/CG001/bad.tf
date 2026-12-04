resource "aws_s3_bucket" "site" {
  bucket = "my-site"
  acl    = "public-read"
}
resource "aws_s3_bucket_acl" "dump" {
  bucket = "dump"
  acl    = "public-read-write"
}
