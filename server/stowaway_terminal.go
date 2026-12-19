package server

import (
	"strings"
	"sync"
	"unicode/utf8"
)

// stowawayTerminal 是 Stowaway admin 交互控制台输出的极简终端模拟器。
//
// admin 使用 go-prompt 之类的行编辑器，输出包含大量重绘序列（\r + ESC[K）、
// 退格以及 shell 的字符回显。直接把原始字节当成日志会出现满屏乱码，因此这里
// 维护一个固定宽度的屏幕模型：提交过的行追加到 committed（只增不减，供事件
// 扫描和命令输出捕获使用），当前未换行的行保存在 cur 中。
type stowawayTerminal struct {
	mu        sync.Mutex
	width     int
	committed []string
	cur       []rune
	col       int
}

func newStowawayTerminal(width int) *stowawayTerminal {
	if width <= 0 {
		width = 500
	}
	return &stowawayTerminal{width: width}
}

func (t *stowawayTerminal) commitLocked() {
	line := strings.TrimRight(string(t.cur), " \t")
	t.committed = append(t.committed, line)
	t.cur = t.cur[:0]
	t.col = 0
}

// Feed 消费一段来自伪终端的原始输出。
func (t *stowawayTerminal) Feed(data []byte) {
	if len(data) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < len(data); {
		b := data[i]
		switch {
		case b == '\r':
			t.col = 0
			i++
			continue
		case b == '\n':
			t.commitLocked()
			i++
			continue
		case b == '\b' || b == 0x7f:
			if t.col > 0 {
				t.col--
			}
			i++
			continue
		case b == '\t':
			// 制表符按 4 列对齐。
			next := ((t.col / 4) + 1) * 4
			for t.col < next {
				t.putRuneLocked(' ')
			}
			i++
			continue
		case b == 0x1b:
			i = t.consumeEscapeLocked(data, i)
			continue
		case b < 0x20:
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		t.putRuneLocked(r)
		i += size
	}
}

func (t *stowawayTerminal) putRuneLocked(r rune) {
	if t.col >= t.width {
		t.commitLocked()
	}
	if t.col > len(t.cur) {
		for len(t.cur) < t.col {
			t.cur = append(t.cur, ' ')
		}
	}
	if t.col < len(t.cur) {
		t.cur[t.col] = r
	} else {
		t.cur = append(t.cur, r)
	}
	t.col++
}

func (t *stowawayTerminal) consumeEscapeLocked(data []byte, i int) int {
	// i 指向 ESC。
	if i+1 >= len(data) {
		return len(data)
	}
	next := data[i+1]
	switch next {
	case '[':
		j := i + 2
		for j < len(data) && !(data[j] >= 0x40 && data[j] <= 0x7e) {
			j++
		}
		if j >= len(data) {
			return len(data)
		}
		final := data[j]
		params := string(data[i+2 : j])
		t.handleCSI(params, final)
		return j + 1
	case ']':
		// OSC 序列，以 BEL 或 ST(ESC \) 结束。
		j := i + 2
		for j < len(data) {
			if data[j] == 0x07 {
				return j + 1
			}
			if data[j] == 0x1b && j+1 < len(data) && data[j+1] == '\\' {
				return j + 2
			}
			j++
		}
		return len(data)
	case '(', ')', '#':
		// 字符集等两字节序列。
		if i+2 < len(data) {
			return i + 3
		}
		return len(data)
	default:
		return i + 2
	}
}

func stowawayCSIParam(params string, def int) int {
	// 只取第一个参数；带私有前缀 ? / > 的参数按默认值处理。
	params = strings.TrimLeft(params, "?>=!")
	if params == "" {
		return def
	}
	if idx := strings.IndexAny(params, ";:"); idx >= 0 {
		params = params[:idx]
	}
	n := 0
	for _, r := range params {
		if r < '0' || r > '9' {
			return def
		}
		n = n*10 + int(r-'0')
	}
	if n == 0 && params != "0" {
		return def
	}
	return n
}

func (t *stowawayTerminal) handleCSI(params string, final byte) {
	// 私有模式序列（ESC[?9001h 等）直接忽略。
	if strings.HasPrefix(params, "?") || strings.HasPrefix(params, ">") || strings.HasPrefix(params, "=") {
		return
	}
	switch final {
	case 'K':
		n := stowawayCSIParam(params, 0)
		col := t.col
		if col > len(t.cur) {
			col = len(t.cur)
		}
		switch n {
		case 0:
			t.cur = t.cur[:col]
		case 1:
			for k := 0; k < col && k < len(t.cur); k++ {
				t.cur[k] = ' '
			}
		case 2:
			t.cur = t.cur[:0]
			t.col = 0
		}
	case 'G':
		n := stowawayCSIParam(params, 1)
		if n < 1 {
			n = 1
		}
		t.col = n - 1
		if t.col > t.width-1 {
			t.col = t.width - 1
		}
	case 'C':
		n := stowawayCSIParam(params, 1)
		t.col += n
		if t.col > t.width-1 {
			t.col = t.width - 1
		}
	case 'D':
		n := stowawayCSIParam(params, 1)
		t.col -= n
		if t.col < 0 {
			t.col = 0
		}
	case 'J':
		// 清屏不丢弃已提交的历史（事件日志仍需保留），只清当前行。
		n := stowawayCSIParam(params, 0)
		if n == 2 || n == 3 {
			t.cur = t.cur[:0]
			t.col = 0
		}
	default:
		// 颜色、光标移动等不影响逐行解析，忽略。
	}
}

func (t *stowawayTerminal) HistoryLen() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.committed)
}

func (t *stowawayTerminal) LinesFrom(from int) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if from < 0 {
		from = 0
	}
	if from >= len(t.committed) {
		return nil
	}
	out := make([]string, len(t.committed)-from)
	copy(out, t.committed[from:])
	return out
}

func (t *stowawayTerminal) CurrentLine() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.cur)
}

// ResetCurrentLine 清空当前未提交行（用于 shell 退出后 go-prompt 尚未重绘提示符，
// 避免旧的 shell 提示符残留在当前行被误判为仍在 shell 中）。
func (t *stowawayTerminal) ResetCurrentLine() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cur = t.cur[:0]
	t.col = 0
}

// ScreenLines 返回最近的已提交行 + 当前行，供前端控制台查看。
func (t *stowawayTerminal) ScreenLines(limit int) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	start := 0
	if limit > 0 && len(t.committed) > limit {
		start = len(t.committed) - limit
	}
	out := make([]string, 0, len(t.committed)-start+1)
	out = append(out, t.committed[start:]...)
	if cur := strings.TrimRight(string(t.cur), " \t"); cur != "" {
		out = append(out, cur)
	}
	return out
}

// AllText 返回已提交行和当前行拼接后的文本，仅用于状态判断/测试。
func (t *stowawayTerminal) AllText() string {
	lines := t.ScreenLines(0)
	return strings.Join(lines, "\n")
}
