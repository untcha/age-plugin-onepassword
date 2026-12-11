package onepassword

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCapStderr(t *testing.T) {
	long := strings.Repeat("x", maxStderr)
	tests := []struct {
		name, in, want string
	}{
		{"short", "account is not signed in", "account is not signed in"},
		{"exactly max", long, long},
		{"over max", long + "tail", long + "…"},
		// "ä" is two bytes; one starting at maxStderr-1 must not be split.
		{"rune at the cut", long[:maxStderr-1] + "äz", long[:maxStderr-1] + "…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := capStderr(tt.in)
			if got != tt.want {
				t.Fatalf("capStderr = %.20q… (len %d), want len %d", got, len(got), len(tt.want))
			}
			if !utf8.ValidString(got) {
				t.Fatal("result is not valid UTF-8")
			}
		})
	}
}
