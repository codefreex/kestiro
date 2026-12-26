terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

resource "google_storage_bucket" "brochures" {
  name                        = "lab-brochures"
  location                    = "EU"
  uniform_bucket_level_access = true
}

resource "google_compute_firewall" "ssh" {
  name          = "allow-ssh"
  network       = "default"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_sql_database_instance" "orders" {
  name             = "orders-db"
  region           = "europe-west3"
  database_version = "POSTGRES_16"

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true

      authorized_networks {
        name  = "everyone"
        value = "0.0.0.0/0"
      }

      authorized_networks {
        name  = "office"
        value = "203.0.114.0/24"
      }
    }
  }
}

resource "google_compute_subnetwork" "default" {
  name          = "default"
  region        = "europe-west3"
  network       = "default"
  ip_cidr_range = "10.0.0.0/24"
}
