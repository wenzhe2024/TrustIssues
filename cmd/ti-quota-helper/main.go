package main

import (
	"fmt"
	"os"
	"strconv"

	"trustissues/internal/quota"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: ti-quota-helper <box-dir> <project-id> <limit-mb>\n")
		os.Exit(2)
	}
	dir := os.Args[1]
	projID, err := strconv.ParseUint(os.Args[2], 10, 32)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid project-id: %v\n", err)
		os.Exit(2)
	}
	limitMB, err := strconv.ParseUint(os.Args[3], 10, 64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid limit-mb: %v\n", err)
		os.Exit(2)
	}
	if err := quota.SetProjectQuota(dir, uint32(projID), limitMB); err != nil {
		fmt.Fprintf(os.Stderr, "set project quota failed: %v\n", err)
		os.Exit(1)
	}
}
