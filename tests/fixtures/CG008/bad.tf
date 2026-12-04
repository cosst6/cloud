resource "aws_iam_user_policy_attachment" "a" {
  user       = "alice"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_iam_policy_attachment" "b" {
  name       = "b"
  users      = ["bob"]
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
