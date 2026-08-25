package main

import "testing"

func TestHashKey(t *testing.T) {
	got := hashKey("demo-key")
	want := "c48a01f49fd0f2cc404bc3cbbc80e91457a3d41bb429a695243de4c61794155c"
	if got != want {
		t.Fatalf("hashKey() = %q, want %q", got, want)
	}
}
