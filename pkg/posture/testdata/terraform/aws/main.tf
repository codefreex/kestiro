terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "eu-central-1"
}

variable "company" {
  default = "lab"
}

locals {
  site = "${var.company}-website" # the old brochure site
}

resource "aws_s3_bucket" "site" {
  bucket = local.site
}

resource "aws_s3_bucket_acl" "site" {
  bucket = aws_s3_bucket.site.id
  acl    = "public-read"
}

resource "aws_s3_bucket" "dropbox" {
  bucket = "lab-dropbox"
}

resource "aws_s3_bucket_public_access_block" "dropbox" {
  bucket            = aws_s3_bucket.dropbox.id
  block_public_acls = false
}

resource "aws_kms_key" "files" {
  description = "customer files"
}

module "network" {
  source = "./network"
}
