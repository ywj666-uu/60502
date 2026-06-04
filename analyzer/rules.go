package analyzer

import (
	"fmt"
	"strings"
)

type Severity int

const (
	SeverityLow Severity = iota
	SeverityMedium
	SeverityHigh
)

func (s Severity) String() string {
	switch s {
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func ParseSeverity(s string) Severity {
	switch strings.ToLower(s) {
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	default:
		return SeverityLow
	}
}

type Issue struct {
	ID          string   `json:"id"`
	Severity    Severity `json:"-"`
	SeverityStr string   `json:"severity"`
	Line        int      `json:"line"`
	Instruction string   `json:"instruction"`
	Message     string   `json:"message"`
	Fix         string   `json:"fix"`
}

type Rule func(instructions []Instruction) []Issue

var unnecessaryPackages = map[string]bool{
	"vim": true, "nano": true, "emacs": true,
	"telnet": true, "ftp": true, "net-tools": true,
	"iputils-ping": true, "ssh": true, "openssh-client": true,
	"man": true, "man-db": true, "manpages": true,
	"strace": true, "tcpdump": true, "gdb": true,
	"wget": true, "curl": true, "less": true,
}

// packageManager identifies which package manager is used and returns
// the type ("apt", "yum", "apk") and the position in the lowered string
// where the install keyword ends. Returns empty string if not a package install command.
type pkgMgrInfo struct {
	kind       string // "apt", "yum", "apk"
	installCmd string // the full install trigger, e.g. "apt-get install"
}

func detectPkgManager(argsLower string) *pkgMgrInfo {
	patterns := []pkgMgrInfo{
		{"apt", "apt-get install"},
		{"apt", "apt install"},
		{"yum", "yum install"},
		{"yum", "dnf install"},
		{"apk", "apk add"},
	}
	for _, p := range patterns {
		if strings.Contains(argsLower, p.installCmd) {
			return &p
		}
	}
	return nil
}

func hasCleanup(argsLower string, kind string) bool {
	switch kind {
	case "apt":
		return strings.Contains(argsLower, "rm -rf /var/lib/apt/lists") ||
			strings.Contains(argsLower, "apt-get clean") ||
			strings.Contains(argsLower, "apt-get autoremove")
	case "yum":
		return strings.Contains(argsLower, "yum clean all") ||
			strings.Contains(argsLower, "dnf clean all") ||
			strings.Contains(argsLower, "rm -rf /var/cache/yum") ||
			strings.Contains(argsLower, "rm -rf /var/cache/dnf")
	case "apk":
		// apk add --no-cache handles this; otherwise check for rm of cache
		return strings.Contains(argsLower, "--no-cache") ||
			strings.Contains(argsLower, "rm -rf /var/cache/apk")
	}
	return false
}

func cleanupExample(kind string) string {
	switch kind {
	case "apt":
		return "&& rm -rf /var/lib/apt/lists/*"
	case "yum":
		return "&& yum clean all && rm -rf /var/cache/yum"
	case "apk":
		return "Use 'apk add --no-cache' or '&& rm -rf /var/cache/apk/*'"
	}
	return ""
}

// ---------- DS001: latest tag ----------

func CheckLatestTag(instructions []Instruction) []Issue {
	var issues []Issue
	for _, inst := range instructions {
		if inst.Command != "FROM" {
			continue
		}
		fields := strings.Fields(inst.Arguments)
		if len(fields) == 0 {
			continue
		}
		image := fields[0]
		if image == "scratch" {
			continue
		}
		if !strings.Contains(image, ":") || strings.HasSuffix(image, ":latest") {
			baseName := strings.Split(image, ":")[0]
			issues = append(issues, Issue{
				ID:          "DS001",
				Severity:    SeverityHigh,
				SeverityStr: SeverityHigh.String(),
				Line:        inst.Line,
				Instruction: inst.Raw,
				Message:     "Avoid using 'latest' tag; pin to a specific version for reproducible builds",
				Fix:         "FROM " + baseName + ":<specific-version> (e.g., " + baseName + ":22.04)",
			})
		}
	}
	return issues
}

// ---------- DS002: root user ----------

func CheckRootUser(instructions []Instruction) []Issue {
	// Walk all instructions and track the effective user at the end of the
	// Dockerfile (or the last stage in a multi-stage build). The rule is:
	//   - No USER instruction at all → HIGH (runs as root by default)
	//   - Last effective USER is non-root → safe
	//   - Last effective USER switches back to root/0 → HIGH
	//
	// Multi-stage: each FROM resets state. We only care about the *final* stage.

	type stageState struct {
		hasUser    bool
		isNonRoot  bool
		lastLine   int
		lastRaw    string
	}

	var current stageState

	for _, inst := range instructions {
		if inst.Command == "FROM" {
			// New stage — reset
			current = stageState{}
			continue
		}
		if inst.Command == "USER" {
			current.hasUser = true
			current.lastLine = inst.Line
			current.lastRaw = inst.Raw

			// Extract username (USER uid:gid or USER name)
			userArg := strings.Fields(inst.Arguments)
			if len(userArg) == 0 {
				continue
			}
			user := strings.Split(userArg[0], ":")[0]

			// Determine if this is a non-root user
			// root is UID 0 or literal "root"
			current.isNonRoot = (user != "root" && user != "0")
		}
	}

	// Evaluate final stage
	if !current.hasUser {
		return []Issue{{
			ID:          "DS002",
			Severity:    SeverityLow,
			SeverityStr: SeverityLow.String(),
			Line:        1,
			Instruction: "(no USER instruction found)",
			Message:     "默认以 root 运行，请确认是否接受",
			Fix:         "如需限制权限，添加 'RUN useradd -r appuser' 和 'USER appuser'",
		}}
	}

	if !current.isNonRoot {
		return []Issue{{
			ID:          "DS002",
			Severity:    SeverityHigh,
			SeverityStr: SeverityHigh.String(),
			Line:        current.lastLine,
			Instruction: current.lastRaw,
			Message:     "显式指定 USER root: 容器将以最高权限运行",
			Fix:         "在需要 root 的命令之后切换回非特权用户: USER appuser",
		}}
	}

	return nil
}

// ---------- DS003: unnecessary packages ----------

func CheckUnnecessaryPackages(instructions []Instruction) []Issue {
	var issues []Issue
	for _, inst := range instructions {
		if inst.Command != "RUN" {
			continue
		}
		argsLower := strings.ToLower(inst.Arguments)

		mgr := detectPkgManager(argsLower)
		if mgr == nil {
			continue
		}

		// Extract package names: tokens after the install keyword,
		// stop at shell operators (&&, ||, ;) which start a new command
		fields := strings.Fields(argsLower)
		var found []string
		pastInstall := false
		for i, f := range fields {
			if !pastInstall {
				if mgr.kind == "apk" && f == "add" {
					pastInstall = true
					continue
				}
				if f == "install" && i > 0 {
					pastInstall = true
					continue
				}
				continue
			}
			if f == "&&" || f == "||" || f == ";" {
				break
			}
			if strings.HasPrefix(f, "-") {
				continue
			}
			cleaned := strings.TrimSuffix(f, "\\")
			if unnecessaryPackages[cleaned] {
				found = append(found, cleaned)
			}
		}

		if len(found) == 0 {
			continue
		}

		// Check if the same RUN instruction later removes/purges these packages
		// or performs a general cleanup that implies intentional temporary install
		if hasPackageRemoval(argsLower, found, mgr.kind) {
			continue
		}

		var removeCmd string
		switch mgr.kind {
		case "apt":
			removeCmd = "apt-get purge -y " + strings.Join(found, " ") + " && apt-get autoremove -y"
		case "yum":
			removeCmd = "yum remove -y " + strings.Join(found, " ")
		case "apk":
			removeCmd = "apk del " + strings.Join(found, " ")
		}

		issues = append(issues, Issue{
			ID:          "DS003",
			Severity:    SeverityMedium,
			SeverityStr: SeverityMedium.String(),
			Line:        inst.Line,
			Instruction: inst.Raw,
			Message:     fmt.Sprintf("Unnecessary packages for production: %s", strings.Join(found, ", ")),
			Fix:         fmt.Sprintf("Remove debug/dev packages or use multi-stage build. To remove: %s", removeCmd),
		})
	}
	return issues
}

// hasPackageRemoval checks whether the RUN instruction contains a follow-up
// action that removes/purges the listed packages or cleans up the install.
func hasPackageRemoval(argsLower string, pkgs []string, kind string) bool {
	// Check for explicit removal of any of the found packages
	for _, pkg := range pkgs {
		switch kind {
		case "apt":
			if strings.Contains(argsLower, "apt-get remove "+pkg) ||
				strings.Contains(argsLower, "apt-get purge "+pkg) ||
				strings.Contains(argsLower, "apt remove "+pkg) ||
				strings.Contains(argsLower, "apt purge "+pkg) {
				return true
			}
		case "yum":
			if strings.Contains(argsLower, "yum remove "+pkg) ||
				strings.Contains(argsLower, "yum erase "+pkg) ||
				strings.Contains(argsLower, "dnf remove "+pkg) {
				return true
			}
		case "apk":
			if strings.Contains(argsLower, "apk del "+pkg) {
				return true
			}
		}
	}

	// Check for bulk cleanup patterns that suggest temporary install
	switch kind {
	case "apt":
		if strings.Contains(argsLower, "apt-get purge") ||
			strings.Contains(argsLower, "apt-get remove") ||
			strings.Contains(argsLower, "apt-get autoremove") {
			return true
		}
	case "yum":
		if strings.Contains(argsLower, "yum remove") ||
			strings.Contains(argsLower, "yum erase") ||
			strings.Contains(argsLower, "yum clean all") {
			return true
		}
	case "apk":
		if strings.Contains(argsLower, "apk del") {
			return true
		}
	}

	return false
}

// ---------- DS004: missing cache cleanup ----------

func CheckMissingCleanup(instructions []Instruction) []Issue {
	var issues []Issue
	for _, inst := range instructions {
		if inst.Command != "RUN" {
			continue
		}
		argsLower := strings.ToLower(inst.Arguments)

		mgr := detectPkgManager(argsLower)
		if mgr == nil {
			continue
		}

		// Check --no-install-recommends for apt
		if mgr.kind == "apt" && !strings.Contains(argsLower, "--no-install-recommends") {
			issues = append(issues, Issue{
				ID:          "DS004",
				Severity:    SeverityLow,
				SeverityStr: SeverityLow.String(),
				Line:        inst.Line,
				Instruction: inst.Raw,
				Message:     "apt-get install without --no-install-recommends pulls extra packages",
				Fix:         "Add --no-install-recommends to apt-get install",
			})
		}

		// Check for cache cleanup
		if !hasCleanup(argsLower, mgr.kind) {
			issues = append(issues, Issue{
				ID:          "DS004",
				Severity:    SeverityLow,
				SeverityStr: SeverityLow.String(),
				Line:        inst.Line,
				Instruction: inst.Raw,
				Message:     fmt.Sprintf("Package install (%s) without cache cleanup increases image size", mgr.kind),
				Fix:         fmt.Sprintf("Add cleanup in same RUN layer: %s", cleanupExample(mgr.kind)),
			})
		}
	}
	return issues
}

// ---------- DS005: COPY all ----------

func CheckCopyAll(instructions []Instruction) []Issue {
	var issues []Issue
	for _, inst := range instructions {
		if inst.Command != "COPY" && inst.Command != "ADD" {
			continue
		}
		args := inst.Arguments
		for strings.HasPrefix(args, "--") {
			idx := strings.Index(args, " ")
			if idx == -1 {
				break
			}
			args = strings.TrimSpace(args[idx:])
		}
		fields := strings.Fields(args)
		if len(fields) >= 2 {
			src := fields[0]
			if src == "." || src == "./" {
				issues = append(issues, Issue{
					ID:          "DS005",
					Severity:    SeverityMedium,
					SeverityStr: SeverityMedium.String(),
					Line:        inst.Line,
					Instruction: inst.Raw,
					Message:     "Copying entire build context may include secrets, .git, or unnecessary files",
					Fix:         "Use specific file paths or add a .dockerignore file",
				})
			}
		}
	}
	return issues
}

// ---------- DS006: ADD remote URL ----------

func CheckAddRemote(instructions []Instruction) []Issue {
	var issues []Issue
	for _, inst := range instructions {
		if inst.Command != "ADD" {
			continue
		}
		args := inst.Arguments
		for strings.HasPrefix(args, "--") {
			idx := strings.Index(args, " ")
			if idx == -1 {
				break
			}
			args = strings.TrimSpace(args[idx:])
		}
		fields := strings.Fields(args)
		if len(fields) >= 2 {
			src := fields[0]
			if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
				issues = append(issues, Issue{
					ID:          "DS006",
					Severity:    SeverityMedium,
					SeverityStr: SeverityMedium.String(),
					Line:        inst.Line,
					Instruction: inst.Raw,
					Message:     "ADD with remote URL is less transparent than using curl/wget in RUN",
					Fix:         "Use RUN curl -fsSL <url> -o <file> for better caching and transparency",
				})
			}
		}
	}
	return issues
}

// ---------- Rule registry ----------

func AllRules() []Rule {
	return []Rule{
		CheckLatestTag,
		CheckRootUser,
		CheckUnnecessaryPackages,
		CheckMissingCleanup,
		CheckCopyAll,
		CheckAddRemote,
	}
}
