package web

import "testing"

func TestHumanNum(t *testing.T) {
	cases := map[int]string{0: "0", 42: "42", 999: "999", 1000: "1.0k", 12345: "12.3k", 2_500_000: "2.5M"}
	for in, want := range cases {
		if got := humanNum(in); got != want {
			t.Errorf("humanNum(%d)=%q want %q", in, got, want)
		}
	}
}
