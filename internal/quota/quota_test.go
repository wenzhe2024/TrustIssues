package quota

import "testing"

func TestValidateShrinkFloor(t *testing.T) {
	if err := ValidateShrink(500*1024*1024, 500); err != nil {
		t.Fatalf("exact match should succeed: %v", err)
	}
	if err := ValidateShrink(500*1024*1024, 1024); err != nil {
		t.Fatalf("grow should succeed: %v", err)
	}
	if err := ValidateShrink(500*1024*1024, 499); err == nil {
		t.Fatalf("shrink below current usage must fail")
	}
}
