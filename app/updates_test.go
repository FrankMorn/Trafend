package main

import "testing"

func TestNotesLine(t *testing.T) {
	for notes, want := range map[string]string{
		"": "",
		"第一个公开预览版。\n\n- 新程序先问你":    "\n第一个公开预览版。",
		"\n\n- 修好了暂停后不恢复的问题\n- 更快": "\n修好了暂停后不恢复的问题",
		"### 改进\n* 更快":             "\n改进",
	} {
		if got := notesLine(notes); got != want {
			t.Errorf("%q: %q, want %q", notes, got, want)
		}
	}
}
