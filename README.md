# DockGuard

Dockerfile security scanner - a command-line tool that detects security configuration issues in Dockerfiles.

## Features

- Parses FROM, RUN, COPY, ADD, USER instructions
- Detects use of `latest` tag (or missing tag)
- Warns when container runs as root
- Identifies unnecessary packages in production images
- Checks for missing apt cache cleanup
- Flags `COPY . .` and `ADD` with remote URLs
- Outputs risk levels with actionable fix suggestions
- JSON report generation for CI integration
- Non-zero exit code when high-severity issues are found

## Installation

```bash
go install dockguard@latest
```

Or build from source:

```bash
git clone <repo-url>
cd dockguard
go build -o dockguard .
```

## Usage

```bash
# Scan a single Dockerfile
dockguard Dockerfile

# Scan a directory recursively
dockguard ./services/

# JSON output for CI
dockguard -f json -o report.json .

# Only show HIGH severity issues
dockguard -s high Dockerfile

# Fail CI on medium+ issues
dockguard --fail-on medium .
```

## Flags

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `text` | Output format: `text`, `json` |
| `--output` | `-o` | stdout | Write report to file |
| `--severity` | `-s` | `low` | Minimum severity to display |
| `--fail-on` | | `high` | Exit non-zero at this severity or above |
| `--quiet` | `-q` | `false` | Suppress summary |
| `--version` | `-v` | | Show version |

## Security Rules

| ID | Severity | Rule |
|----|----------|------|
| DS001 | HIGH | FROM uses `latest` or no tag |
| DS002 | HIGH | Container runs as root (no USER or USER root) |
| DS003 | MEDIUM | Unnecessary packages installed (vim, telnet, etc.) |
| DS004 | LOW | apt-get without `--no-install-recommends` or cache cleanup |
| DS005 | MEDIUM | COPY/ADD entire build context (`. .`) |
| DS006 | MEDIUM | ADD with remote URL |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No issues at or above `--fail-on` level |
| 1 | Issues found at or above `--fail-on` level |
| 2 | Tool error (file not found, parse failure) |

## CI Integration

### GitHub Actions

```yaml
- name: Scan Dockerfiles
  run: |
    go install dockguard@latest
    dockguard --fail-on high --format json --output report.json .
```

### GitLab CI

```yaml
dockerfile-lint:
  script:
    - go install dockguard@latest
    - dockguard --fail-on medium .
```

## Example Output

```
==> Dockerfile
  [HIGH] DS001 (line 1)
       Avoid using 'latest' tag; pin to a specific version for reproducible builds
       Instruction: FROM ubuntu
       Fix: FROM ubuntu:<specific-version> (e.g., ubuntu:22.04)

  [HIGH] DS002 (line 1)
       Container will run as root; add a USER instruction to run as non-root
       Instruction: (missing USER instruction)
       Fix: Add 'RUN useradd -r appuser && USER appuser' before ENTRYPOINT/CMD

  [MEDIUM] DS003 (line 2)
       Unnecessary packages installed: vim, curl, net-tools
       Instruction: RUN apt-get update && apt-get install -y python3 vim curl net-tools
       Fix: Remove packages not required at runtime: vim, curl, net-tools

--- Summary ---
  Files scanned: 1
  Total issues:  6
  HIGH: 2  |  MEDIUM: 3  |  LOW: 1
```

## License

See [LICENSE](LICENSE) file.
