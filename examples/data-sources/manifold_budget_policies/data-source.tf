data "manifold_budget_policies" "all" {}

output "monthly_budget_titles" {
  value = [for p in data.manifold_budget_policies.all.policies : p.title if try(p.limit.period, null) == "month"]
}
