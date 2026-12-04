resource "aws_s3_bucket_policy" "open" {
  bucket = "open"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::open/*" }]
  })
}
# Found in the held-out CloudGoat test: a Referer header is set by the caller, so it protects nothing.
resource "aws_s3_bucket_policy" "referer_only" {
  bucket = "flags"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::flags/*"
      Condition = { StringLike = { "aws:Referer" = "http://example.com/*" } }
    }]
  })
}
