package tui

import "testing"

func TestHostBoundsAndSliderLogic(t *testing.T) {
	b, err := HostBounds(t.TempDir(), 128)
	if err != nil {
		t.Fatalf("HostBounds: %v", err)
	}
	if b.MaxMemoryMB == 0 || b.MaxCores == 0 || b.MaxDiskMB < 128 || b.MinDiskMB != 128 {
		t.Fatalf("unexpected bounds: %+v", b)
	}

	if got := clamp(5, 64, 1024); got != 64 {
		t.Fatalf("clamp low: got %d, want 64", got)
	}
	if got := clamp(2048, 64, 1024); got != 1024 {
		t.Fatalf("clamp high: got %d, want 1024", got)
	}

	s := slider{label: "DISK", unit: "MB", min: 128, max: 2048, step: 128, val: 512}
	typed := "1024"
	applyTyped(&s, &typed)
	if s.val != 1024 || typed != "" {
		t.Fatalf("applyTyped exact: val=%d typed=%q", s.val, typed)
	}

	typed = "10"
	applyTyped(&s, &typed)
	if s.val != 128 {
		t.Fatalf("applyTyped below min should clamp to 128, got %d", s.val)
	}
}
