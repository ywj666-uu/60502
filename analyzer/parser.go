package analyzer

import (
	"bufio"
	"os"
	"strings"
)

type Instruction struct {
	Line      int
	Command   string
	Arguments string
	Raw       string
}

func ParseDockerfile(path string) ([]Instruction, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Phase 1: read all lines, strip inline comments, record line numbers
	type rawLine struct {
		num  int
		text string
	}
	var lines []rawLine
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		text := scanner.Text()
		lines = append(lines, rawLine{num: lineNum, text: text})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// Phase 2: strip comment-only lines, join continuation lines
	// A line ending with \ means the next line is a continuation.
	// Comment lines (starting with #) that appear inside a continuation block
	// are ignored but do NOT break the continuation.
	type logicalLine struct {
		startLine int
		content   string
	}
	var logical []logicalLine
	var buf strings.Builder
	startLine := 0
	inContinuation := false

	for _, rl := range lines {
		trimmed := strings.TrimSpace(rl.text)

		// Pure comment line
		if strings.HasPrefix(trimmed, "#") {
			if inContinuation {
				// Inside a continuation block, skip comment but stay in continuation
				continue
			}
			// Standalone comment, skip entirely
			continue
		}

		// Empty line
		if trimmed == "" {
			if inContinuation {
				// Empty line inside continuation — treat as whitespace, stay in continuation
				continue
			}
			continue
		}

		if !inContinuation {
			startLine = rl.num
			buf.Reset()
		}

		// Check if line ends with backslash (continuation)
		if strings.HasSuffix(trimmed, "\\") {
			content := strings.TrimSuffix(trimmed, "\\")
			if buf.Len() > 0 {
				buf.WriteString(" ")
			}
			buf.WriteString(strings.TrimSpace(content))
			inContinuation = true
		} else {
			// Final line of this logical instruction
			if buf.Len() > 0 {
				buf.WriteString(" ")
			}
			buf.WriteString(trimmed)
			logical = append(logical, logicalLine{startLine: startLine, content: buf.String()})
			buf.Reset()
			inContinuation = false
		}
	}

	// Flush remaining continuation (file ended mid-continuation)
	if inContinuation && buf.Len() > 0 {
		logical = append(logical, logicalLine{startLine: startLine, content: buf.String()})
	}

	// Phase 3: parse each logical line into Command + Arguments
	var instructions []Instruction
	for _, ll := range logical {
		content := strings.TrimSpace(ll.content)
		if content == "" {
			continue
		}
		cmd, args := splitInstruction(content)
		if cmd == "" {
			continue
		}
		instructions = append(instructions, Instruction{
			Line:      ll.startLine,
			Command:   cmd,
			Arguments: args,
			Raw:       content,
		})
	}

	return instructions, nil
}

func splitInstruction(line string) (string, string) {
	parts := strings.SplitN(line, " ", 2)
	cmd := strings.ToUpper(strings.TrimSpace(parts[0]))
	args := ""
	if len(parts) > 1 {
		args = strings.TrimSpace(parts[1])
	}
	return cmd, args
}
