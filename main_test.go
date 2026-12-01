package main

import "testing"

func TestParsePIDRejectsProcessGroups(t *testing.T) {
	// Only parse: never send signals for these dangerous target values.
	for _, input := range []string{"0", "-1", "-42", " 0\n", "", "not-a-pid", "99999999999999999999999999999999"} {
		t.Run(input, func(t *testing.T) {
			if pid, err := parsePID(input); err == nil {
				t.Errorf("parsePID(%q) = %d without error, want rejection", input, pid)
			}
		})
	}
}

func TestParsePIDAcceptsSingleProcess(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int
	}{{"42", 42}, {" 1234\n", 1234}, {"1", 1}} {
		if pid, err := parsePID(tc.input); err != nil || pid != tc.want {
			t.Errorf("parsePID(%q) = %d, %v; want %d, nil", tc.input, pid, err, tc.want)
		}
	}
}
