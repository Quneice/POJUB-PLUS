//go:build !windows

package server

import "os/exec"

func hideSuo5CmdWindow(cmd *exec.Cmd) {}
