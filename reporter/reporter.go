package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"dockguard/analyzer"
)

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
	colorGray   = "\033[90m"
)

func severityColor(s analyzer.Severity) string {
	switch s {
	case analyzer.SeverityHigh:
		return colorRed
	case analyzer.SeverityMedium:
		return colorYellow
	default:
		return colorCyan
	}
}

func PrintText(w io.Writer, report analyzer.Report, minSeverity analyzer.Severity, quiet bool) {
	for _, file := range report.Files {
		filtered := filterIssues(file.Issues, minSeverity)
		if len(filtered) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s==> %s%s\n", colorGray, file.Path, colorReset)
		for _, issue := range filtered {
			color := severityColor(issue.Severity)
			fmt.Fprintf(w, "  %s[%s]%s %s (line %d)\n",
				color, issue.SeverityStr, colorReset, issue.ID, issue.Line)
			fmt.Fprintf(w, "       %s\n", issue.Message)
			fmt.Fprintf(w, "       %sInstruction:%s %s\n", colorGray, colorReset, truncate(issue.Instruction, 80))
			fmt.Fprintf(w, "       %sFix:%s %s\n", colorGray, colorReset, issue.Fix)
		}
	}

	if !quiet {
		fmt.Fprintf(w, "\n%s--- Summary ---%s\n", colorGray, colorReset)
		fmt.Fprintf(w, "  Files scanned: %d\n", report.Summary.FilesScanned)
		fmt.Fprintf(w, "  Total issues:  %d\n", report.Summary.TotalIssues)
		fmt.Fprintf(w, "  %sHIGH: %d%s  |  %sMEDIUM: %d%s  |  %sLOW: %d%s\n",
			colorRed, report.Summary.High, colorReset,
			colorYellow, report.Summary.Medium, colorReset,
			colorCyan, report.Summary.Low, colorReset)
	}
}

func PrintJSON(w io.Writer, report analyzer.Report, minSeverity analyzer.Severity) error {
	filtered := filterReport(report, minSeverity)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(filtered)
}

func filterReport(report analyzer.Report, minSeverity analyzer.Severity) analyzer.Report {
	var files []analyzer.FileResult
	var summary analyzer.Summary
	summary.FilesScanned = report.Summary.FilesScanned

	for _, f := range report.Files {
		filtered := filterIssues(f.Issues, minSeverity)
		if len(filtered) > 0 {
			files = append(files, analyzer.FileResult{Path: f.Path, Issues: filtered})
			for _, issue := range filtered {
				summary.TotalIssues++
				switch issue.Severity {
				case analyzer.SeverityHigh:
					summary.High++
				case analyzer.SeverityMedium:
					summary.Medium++
				case analyzer.SeverityLow:
					summary.Low++
				}
			}
		}
	}

	if files == nil {
		files = []analyzer.FileResult{}
	}

	return analyzer.Report{Files: files, Summary: summary}
}

func filterIssues(issues []analyzer.Issue, minSeverity analyzer.Severity) []analyzer.Issue {
	var result []analyzer.Issue
	for _, issue := range issues {
		if issue.Severity >= minSeverity {
			result = append(result, issue)
		}
	}
	return result
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > max {
		return s[:max-3] + "..."
	}
	return s
}
