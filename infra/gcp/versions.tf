terraform {
  required_version = ">= 1.9"
  required_providers {
    google  = { source = "hashicorp/google", version = "~> 8.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
  # State stays local and git-ignored: it contains the canary service-account key.
}

provider "google" {
  project = var.project_id
  region  = var.region
  default_labels = {
    project    = "triggerhunt"
    managed-by = "terraform"
  }
}

data "google_project" "this" {
  depends_on = [google_project_service.apis] # needs cloudresourcemanager enabled
}
