provider "aws" {
  region = "eu-central-1"
}

data "archive_file" "statement_api" {
  type        = "zip"
  source_dir  = "${path.module}/../app"
  output_path = "${path.module}/build/statement_api.zip"
}

resource "aws_s3_bucket" "cardholder_data" {
  bucket = "finapp-cardholder-data"
}

resource "aws_iam_role" "statement_api" {
  name = "finapp-statement-api"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "statement_api" {
  name = "finapp-statement-api"
  role = aws_iam_role.statement_api.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }]
  })
}

resource "aws_lambda_function" "statement_api" {
  function_name    = "finapp-statement-api"
  role             = aws_iam_role.statement_api.arn
  handler          = "handler.handler"
  runtime          = "python3.12"
  filename         = data.archive_file.statement_api.output_path
  source_code_hash = data.archive_file.statement_api.output_base64sha256
  environment {
    variables = { STATEMENT_BUCKET = aws_s3_bucket.cardholder_data.bucket }
  }
}

resource "aws_lambda_function_url" "statement_api" {
  function_name      = aws_lambda_function.statement_api.function_name
  authorization_type = "NONE"
}
