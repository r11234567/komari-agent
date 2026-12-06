package pluginprobe

import "strings"

const maxDiagnosticDetailLen = 160

// SanitizeDiagnosticDetail returns a single-line bounded printable ASCII summary
// suitable for forwarding diagnostic errors over plugin capability streams.
func SanitizeDiagnosticDetail(err error) string {
	if err == nil {
		return ""
	}
	return SanitizeDiagnosticText(err.Error())
}

func SanitizeDiagnosticText(text string) string {
	if text == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(text), maxDiagnosticDetailLen))
	pendingSpace := false
	for i := 0; i < len(text) && b.Len() < maxDiagnosticDetailLen; i++ {
		ch := text[i]
		if ch > 0x20 && ch < 0x7f {
			if pendingSpace && b.Len() > 0 {
				if b.Len()+1 >= maxDiagnosticDetailLen {
					break
				}
				b.WriteByte(' ')
			}
			pendingSpace = false
			b.WriteByte(ch)
			continue
		}
		if b.Len() > 0 {
			pendingSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}
