package run

// CloseInheritedFDs is a no-op: Go on Windows passes only explicitly listed
// handles to a child.
func CloseInheritedFDs() {}
