package cli

import "testing"

func TestSafeName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"deploy", "deploy"},
		{"age-test/slash", "age-test/slash"},
		{"Grüße 🔑", "Grüße 🔑"},
		{"a\nAGE-PLUGIN-ONEPASSWORD-1FAKE", "a?AGE-PLUGIN-ONEPASSWORD-1FAKE"},
		{"a\r\nb", "a??b"},
		{"\x1b[31mred", "?[31mred"},
		{"tab\there", "tab?here"},
		{"c1\u009bcontrol", "c1?control"},
	}
	for _, tt := range tests {
		if got := safeName(tt.in); got != tt.want {
			t.Errorf("safeName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
