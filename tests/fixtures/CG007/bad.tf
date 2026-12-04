resource "aws_iam_policy" "ci" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["iam:PassRole"], Resource = "*" },
      { Effect = "Allow", Action = ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource = "*" }
    ]
  })
}
resource "aws_iam_role_policy" "dev" {
  role   = "dev"
  policy = <<EOT
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:Attach*"],"Resource":"*"}]}
EOT
}
