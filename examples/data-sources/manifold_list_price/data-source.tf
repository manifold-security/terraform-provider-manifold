# Pin `at` so the result doesn't move when the list price changes.
data "manifold_list_price" "example" {
  model = "example-model"
  at    = "2027-01-01T00:00:00Z"
}

# A negotiated discount off the list price in effect when the agreement starts.
resource "manifold_negotiated_rate" "discounted" {
  model          = data.manifold_list_price.example.matched_model
  effective_from = data.manifold_list_price.example.at
  rates = {
    input  = data.manifold_list_price.example.rates.input * 0.8
    output = data.manifold_list_price.example.rates.output * 0.8
  }
}
