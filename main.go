package main

import (
	"flag"
	"fmt"
	"os"

	"dockguard/analyzer"
	"dockguard/reporter"
)

const version = "1.0.0"

func main() {
	var (
		format   string
		output   string
		severity string
		failOn   string
		quiet    bool
		showVer  bool
	)

	flag.StringVar(&format, "format", "text", "Output format: text, json")
	flag.StringVar(&format, "f", "text", "Output format: text, json (shorthand)")
	flag.StringVar(&output, "output", "", "Write report to file (default: stdout)")
	flag.StringVar(&output, "o", "", "Write report to file (shorthand)")
	flag.StringVar(&severity, "severity", "low", "Minimum severity to report: low, medium, high")
	flag.StringVar(&severity, "s", "low", "Minimum severity to report (shorthand)")
	flag.StringVar(&failOn, "fail-on", "high", "Exit non-zero if issues at or above: low, medium, high")
	flag.BoolVar(&quiet, "quiet", false, "Only output issues, no summary")
	flag.BoolVar(&quiet, "q", false, "Only output issues (shorthand)")
	flag.BoolVar(&showVer, "version", false, "Show version")
	flag.BoolVar(&showVer, "v", false, "Show version (shorthand)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "dockguard - Dockerfile security scanner\n\n")
		fmt.Fprintf(os.Stderr, "Usage: dockguard [flags] <path...>\n\n")
		fmt.Fprintf(os.Stderr, "Scans Dockerfiles for security configuration issues.\n")
		fmt.Fprintf(os.Stderr, "Paths can be files or directories (recursive scan).\n\n")
		fmt.Fprintf(os.Stderr, "Flags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExit codes:\n")
		fmt.Fprintf(os.Stderr, "  0  No issues at or above --fail-on severity\n")
		fmt.Fprintf(os.Stderr, "  1  Issues found at or above --fail-on severity\n")
		fmt.Fprintf(os.Stderr, "  2  Tool error (file not found, parse error)\n")
	}

	flag.Parse()

	if showVer {
		fmt.Printf("dockguard v%s\n", version)
		os.Exit(0)
	}

	paths := flag.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}

	files, err := analyzer.DiscoverDockerfiles(paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "No Dockerfiles found in specified paths\n")
		os.Exit(2)
	}

	var results []analyzer.FileResult
	for _, f := range files {
		result, err := analyzer.Analyze(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing %s: %v\n", f, err)
			os.Exit(2)
		}
		results = append(results, *result)
	}

	report := analyzer.BuildReport(results)
	minSev := analyzer.ParseSeverity(severity)
	failSev := analyzer.ParseSeverity(failOn)

	var w *os.File
	if output != "" {
		w, err = os.Create(output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error creating output file: %v\n", err)
			os.Exit(2)
		}
		defer w.Close()
	} else {
		w = os.Stdout
	}

	switch format {
	case "json":
		if err := reporter.PrintJSON(w, report, minSev); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing JSON: %v\n", err)
			os.Exit(2)
		}
	default:
		reporter.PrintText(w, report, minSev, quiet)
	}

	if analyzer.HasIssuesAtOrAbove(report, failSev) {
		os.Exit(1)
	}
}
