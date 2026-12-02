package authz

import "testing"

// Expression evaluator tests.

func TestStatusAndVerifierSemantics(t *testing.T) {
	ctx := Context{"steps.check.outcome": "failure", "steps.check.conclusion": "failure"}
	failed := Status{"success": false, "failure": true, "cancelled": false}
	cases := []struct {
		expr string
		want any
	}{{"", false}, {"true", false}, {"false", false}, {"always()", true}, {"success()", false}, {"failure()", true}, {"cancelled()", false}, {"!cancelled()", true},
		{"always() && steps.check.outcome == 'success'", false},
		{"always() || steps.check.outcome == 'success'", true},
		{"always() && steps.check.outcome != 'success'", true},
		{"always() && !(steps.check.outcome != 'success')", false},
		{"steps.check.outcome != 'success'", false},
		{"always() && (steps.check.outcome == 'success' || failure())", true}}
	for _, c := range cases {
		if got := Evaluate(c.expr, ctx, failed); got != c.want {
			t.Errorf("%q: got %v want %v", c.expr, got, c.want)
		}
	}
	ctx["steps.check.conclusion"] = "success"
	continued := DefaultStatus()
	for expr, want := range map[string]any{
		"always() && steps.check.conclusion == 'success'": true,
		"always() && steps.check.outcome == 'success'":    false,
		"steps.check.conclusion == 'success'":             true,
	} {
		if got := Evaluate(expr, ctx, continued); got != want {
			t.Errorf("%q: got %v want %v", expr, got, want)
		}
	}
}

func TestUnknownsDoNotBecomeSafe(t *testing.T) {
	status := DefaultStatus()
	for _, text := range []string{"opaqueAuthorize()", "contains(fromJSON('[1]'),1)", "a > 2", "${{ broken }} trailing", "a == 1"} {
		if got := Evaluate(text, Context{}, status); got != Unknown {
			t.Errorf("%q: got %v", text, got)
		}
	}
	for text, want := range map[string]any{"false && opaqueAuthorize()": false, "true || opaqueAuthorize()": true, "'Success' == 'success'": true, "'1' == 1": Unknown} {
		if got := Evaluate(text, Context{}, status); got != want {
			t.Errorf("%q: got %v want %v", text, got, want)
		}
	}
}

func TestPrecedenceAndTruthiness(t *testing.T) {
	s := DefaultStatus()
	for text, want := range map[string]any{"true || false && false": true, "(true || false) && false": false, "'false'": true, "''": false, "!false": true,
		"startsWith('Dependabot/pkg','dependabot/')": true} {
		if got := Evaluate(text, Context{}, s); got != want {
			t.Errorf("%q: got %v want %v", text, got, want)
		}
	}
}
