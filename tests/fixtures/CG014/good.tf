resource "aws_cloudtrail" "t" {
  name                       = "t"
  s3_bucket_name             = "trail-logs"
  is_multi_region_trail      = true
  enable_log_file_validation = true
}
