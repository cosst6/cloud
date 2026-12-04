resource "aws_instance" "a" {
  ami           = "ami-123"
  instance_type = "t3.micro"
}
resource "aws_launch_template" "b" {
  image_id = "ami-123"
  metadata_options {
    http_tokens = "optional"
  }
}
