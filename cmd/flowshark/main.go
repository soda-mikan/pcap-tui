package main

import (
	"flag"
	"fmt"
	"os"

	"pcap-tui/internal/tshark"
	"pcap-tui/internal/ui"
)

const appName = "Flowshark"

func main() {
	var readPath string
	var readPathShort string

	flags := flag.NewFlagSet("flowshark", flag.ExitOnError)
	flags.StringVar(&readPath, "read", "", "pcap file to read")
	flags.StringVar(&readPathShort, "r", "", "pcap file to read")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "%s - terminal pcap viewer backed by tshark\n\n", appName)
		fmt.Fprintf(flags.Output(), "Usage:\n  flowshark -r capture.pcap\n  flowshark --read capture.pcap\n\n")
		flags.PrintDefaults()
	}

	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if readPath == "" {
		readPath = readPathShort
	}
	if readPath == "" {
		flags.Usage()
		os.Exit(2)
	}

	if err := validateReadPath(readPath); err != nil {
		fmt.Fprintf(os.Stderr, "flowshark: %v\n", err)
		os.Exit(1)
	}

	runner, err := tshark.NewRunner(readPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flowshark: %v\n", err)
		os.Exit(1)
	}

	if err := ui.Run(appName, readPath, runner); err != nil {
		fmt.Fprintf(os.Stderr, "flowshark: %v\n", err)
		os.Exit(1)
	}
}

func validateReadPath(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("pcap file does not exist: %s", path)
		}
		return fmt.Errorf("cannot access pcap file %s: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("pcap path is a directory, not a file: %s", path)
	}
	return nil
}
