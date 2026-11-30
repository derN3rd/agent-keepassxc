// Package docs embeds the agent guide printed by bare `akpxc`.
package docs

import _ "embed"

//go:embed agent-guide.md
var AgentGuide string
