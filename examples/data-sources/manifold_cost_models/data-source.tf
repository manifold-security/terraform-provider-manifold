data "manifold_cost_models" "example" {
  query = "example"
  from  = "2026-01-01"
  to    = "2026-03-31"
}

output "unpriced_models" {
  value = [for m in data.manifold_cost_models.example.models : m.model if m.basis == "unpriced"]
}
