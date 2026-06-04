package analyzer

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type FileResult struct {
	Path   string  `json:"path"`
	Issues []Issue `json:"issues"`
}

type Report struct {
	Files   []FileResult `json:"files"`
	Summary Summary      `json:"summary"`
}

type Summary struct {
	FilesScanned int `json:"files_scanned"`
	TotalIssues  int `json:"total_issues"`
	High         int `json:"high"`
	Medium       int `json:"medium"`
	Low          int `json:"low"`
}

func Analyze(path string) (*FileResult, error) {
	instructions, err := ParseDockerfile(path)
	if err != nil {
		return nil, err
	}

	var allIssues []Issue
	for _, rule := range AllRules() {
		issues := rule(instructions)
		allIssues = append(allIssues, issues...)
	}

	sort.Slice(allIssues, func(i, j int) bool {
		if allIssues[i].Line != allIssues[j].Line {
			return allIssues[i].Line < allIssues[j].Line
		}
		return allIssues[i].ID < allIssues[j].ID
	})

	return &FileResult{
		Path:   path,
		Issues: allIssues,
	}, nil
}

func DiscoverDockerfiles(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.Walk(p, func(path string, fi os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if fi.IsDir() {
				return nil
			}
			name := fi.Name()
			if name == "Dockerfile" || strings.HasSuffix(strings.ToLower(name), ".dockerfile") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

func BuildReport(results []FileResult) Report {
	var summary Summary
	summary.FilesScanned = len(results)
	for _, r := range results {
		for _, issue := range r.Issues {
			summary.TotalIssues++
			switch issue.Severity {
			case SeverityHigh:
				summary.High++
			case SeverityMedium:
				summary.Medium++
			case SeverityLow:
				summary.Low++
			}
		}
	}
	return Report{
		Files:   results,
		Summary: summary,
	}
}

func HasIssuesAtOrAbove(report Report, threshold Severity) bool {
	for _, f := range report.Files {
		for _, issue := range f.Issues {
			if issue.Severity >= threshold {
				return true
			}
		}
	}
	return false
}
