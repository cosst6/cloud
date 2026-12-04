resource "aws_iam_policy" "ci" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource = "*" },
      { Effect = "Deny", Action = ["iam:PassRole"], Resource = "*" },
      { Effect = "Allow", Action = ["iam:GetRole", "iam:ListRoles"], Resource = "*" }
    ]
  })
}
