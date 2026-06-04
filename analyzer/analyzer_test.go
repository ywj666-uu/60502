package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParserJoinsContinuationLines(t *testing.T) {
	content := `FROM ubuntu:22.04
RUN apt-get update && \
    apt-get install -y \
    # this is a comment inside continuation
    python3 && \
    rm -rf /var/lib/apt/lists/*
USER app
`
	path := writeTempDockerfile(t, content)
	instructions, err := ParseDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(instructions) != 3 {
		t.Fatalf("expected 3 instructions, got %d", len(instructions))
	}

	// RUN should be fully joined
	run := instructions[1]
	if run.Command != "RUN" {
		t.Fatalf("expected RUN, got %s", run.Command)
	}
	if run.Line != 2 {
		t.Fatalf("expected line 2, got %d", run.Line)
	}
	// Should contain both apt-get and rm in one instruction
	if !(contains(run.Arguments, "apt-get update") && contains(run.Arguments, "rm -rf")) {
		t.Fatalf("continuation not joined properly: %s", run.Arguments)
	}
}

func TestParserStripsComments(t *testing.T) {
	content := `# comment at top
FROM alpine:3.19
# another comment
RUN echo hello
`
	path := writeTempDockerfile(t, content)
	instructions, err := ParseDockerfile(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(instructions) != 2 {
		t.Fatalf("expected 2 instructions, got %d", len(instructions))
	}
	if instructions[0].Command != "FROM" {
		t.Fatalf("expected FROM, got %s", instructions[0].Command)
	}
}

func TestCheckRootUser_NoUser(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "FROM", Arguments: "ubuntu:22.04", Raw: "FROM ubuntu:22.04"},
		{Line: 2, Command: "RUN", Arguments: "echo hi", Raw: "RUN echo hi"},
	}
	issues := CheckRootUser(instructions)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if issues[0].Severity != SeverityLow {
		t.Fatalf("expected LOW severity for missing USER, got %s", issues[0].SeverityStr)
	}
}

func TestCheckRootUser_ExplicitRoot(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "FROM", Arguments: "ubuntu:22.04", Raw: "FROM ubuntu:22.04"},
		{Line: 2, Command: "USER", Arguments: "root", Raw: "USER root"},
	}
	issues := CheckRootUser(instructions)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if issues[0].Severity != SeverityHigh {
		t.Fatalf("expected HIGH severity for explicit USER root, got %s", issues[0].SeverityStr)
	}
}

func TestCheckRootUser_NonRoot(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "FROM", Arguments: "ubuntu:22.04", Raw: "FROM ubuntu:22.04"},
		{Line: 2, Command: "USER", Arguments: "appuser", Raw: "USER appuser"},
	}
	issues := CheckRootUser(instructions)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues for non-root user, got %d", len(issues))
	}
}

func TestCheckRootUser_MultiStage(t *testing.T) {
	// First stage is root, final stage has USER
	instructions := []Instruction{
		{Line: 1, Command: "FROM", Arguments: "ubuntu:22.04 AS builder", Raw: "FROM ubuntu:22.04 AS builder"},
		{Line: 2, Command: "RUN", Arguments: "make", Raw: "RUN make"},
		{Line: 3, Command: "FROM", Arguments: "alpine:3.19", Raw: "FROM alpine:3.19"},
		{Line: 4, Command: "USER", Arguments: "nobody", Raw: "USER nobody"},
	}
	issues := CheckRootUser(instructions)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues (final stage is non-root), got %d", len(issues))
	}
}

func TestCheckUnnecessaryPackages_Apt(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "RUN", Arguments: "apt-get install -y vim python3 strace", Raw: "RUN apt-get install -y vim python3 strace"},
	}
	issues := CheckUnnecessaryPackages(instructions)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if !contains(issues[0].Message, "vim") || !contains(issues[0].Message, "strace") {
		t.Fatalf("expected vim and strace in message: %s", issues[0].Message)
	}
	if !contains(issues[0].Fix, "apt-get purge") {
		t.Fatalf("expected apt purge command in fix: %s", issues[0].Fix)
	}
}

func TestCheckUnnecessaryPackages_WithRemoval(t *testing.T) {
	// Install + purge in same RUN → should NOT report
	instructions := []Instruction{
		{Line: 1, Command: "RUN",
			Arguments: "apt-get install -y vim python3 && do-something && apt-get purge -y vim && apt-get autoremove -y",
			Raw:       "RUN apt-get install -y vim python3 && do-something && apt-get purge -y vim && apt-get autoremove -y"},
	}
	issues := CheckUnnecessaryPackages(instructions)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues when package is removed in same layer, got %d", len(issues))
	}
}

func TestCheckUnnecessaryPackages_YumWithClean(t *testing.T) {
	// yum install + yum clean all → should NOT report
	instructions := []Instruction{
		{Line: 1, Command: "RUN",
			Arguments: "yum install -y telnet && yum clean all",
			Raw:       "RUN yum install -y telnet && yum clean all"},
	}
	issues := CheckUnnecessaryPackages(instructions)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues when yum clean all present, got %d", len(issues))
	}
}

func TestCheckUnnecessaryPackages_Yum(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "RUN", Arguments: "yum install -y telnet java", Raw: "RUN yum install -y telnet java"},
	}
	issues := CheckUnnecessaryPackages(instructions)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if !contains(issues[0].Fix, "yum remove") {
		t.Fatalf("expected yum remove in fix: %s", issues[0].Fix)
	}
}

func TestCheckUnnecessaryPackages_Apk(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "RUN", Arguments: "apk add nano curl", Raw: "RUN apk add nano curl"},
	}
	issues := CheckUnnecessaryPackages(instructions)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if !contains(issues[0].Fix, "apk del") {
		t.Fatalf("expected apk del in fix: %s", issues[0].Fix)
	}
}

func TestCheckMissingCleanup_AptWithCleanup(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "RUN", Arguments: "apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*",
			Raw: "RUN apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*"},
	}
	issues := CheckMissingCleanup(instructions)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues with proper cleanup, got %d", len(issues))
	}
}

func TestCheckMissingCleanup_YumNoCleanup(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "RUN", Arguments: "yum install -y java", Raw: "RUN yum install -y java"},
	}
	issues := CheckMissingCleanup(instructions)
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if !contains(issues[0].Fix, "yum clean all") {
		t.Fatalf("expected yum cleanup suggestion: %s", issues[0].Fix)
	}
}

func TestCheckMissingCleanup_ApkNoCache(t *testing.T) {
	instructions := []Instruction{
		{Line: 1, Command: "RUN", Arguments: "apk add --no-cache python3", Raw: "RUN apk add --no-cache python3"},
	}
	issues := CheckMissingCleanup(instructions)
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues with --no-cache, got %d", len(issues))
	}
}

func TestHasIssuesAtOrAbove(t *testing.T) {
	report := Report{
		Files: []FileResult{{
			Issues: []Issue{
				{Severity: SeverityLow},
				{Severity: SeverityMedium},
			},
		}},
	}
	if HasIssuesAtOrAbove(report, SeverityHigh) {
		t.Fatal("should not flag high when only low/medium present")
	}
	if !HasIssuesAtOrAbove(report, SeverityMedium) {
		t.Fatal("should flag medium")
	}
	if !HasIssuesAtOrAbove(report, SeverityLow) {
		t.Fatal("should flag low")
	}
}

func writeTempDockerfile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
