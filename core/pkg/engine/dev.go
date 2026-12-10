package engine

import (
	"strings"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/known"
)

// devModeOn lets through the toolchain downloads already waiting for an
// answer: developer mode was turned on from that very question. The
// toolchain stays undecided; only this wait ends.
func (e *Engine) devModeOn() {
	for _, p := range e.prompts.List() {
		if strings.HasPrefix(p.AppID, apps.DevPrefix) && known.Registry(p.Domain) {
			e.prompts.Drop(p.AppID, true)
		}
	}
}
