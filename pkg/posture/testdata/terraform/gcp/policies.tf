resource "google_compute_firewall_policy" "company" {
  parent     = "organizations/77"
  short_name = "company"
}

resource "google_compute_firewall_policy_rule" "orders" {
  firewall_policy = google_compute_firewall_policy.company.name
  action          = "allow"
  direction       = "INGRESS"
  priority        = 300

  match {
    src_ip_ranges = ["0.0.0.0/0"]
    layer4_configs {
      ip_protocol = "tcp"
      ports       = ["5432"]
    }
  }
}

resource "google_compute_network_firewall_policy" "shop" {
  name = "shop-policy"
}

resource "google_compute_network_firewall_policy_rule" "remote" {
  firewall_policy = google_compute_network_firewall_policy.shop.name
  action          = "allow"
  direction       = "INGRESS"
  priority        = 1000

  match {
    src_ip_ranges = ["0.0.0.0/0"]
    layer4_configs {
      ip_protocol = "tcp"
      ports       = ["3389", "443"]
    }
  }
}

resource "google_compute_region_network_firewall_policy_rule" "orders" {
  firewall_policy = "shop-policy"
  region          = "europe-west3"
  action          = "allow"
  direction       = "INGRESS"
  priority        = 1000

  match {
    src_ip_ranges = ["0.0.0.0/0"]
    layer4_configs {
      ip_protocol = "tcp"
      ports       = ["3306"]
    }
  }
}
