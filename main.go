package main

import (
	"fmt"
	"os"

	"github.com/komari-monitor/komari-agent/cmd"
	"github.com/komari-monitor/komari-agent/core/pluginprobe"
	"github.com/komari-monitor/komari-agent/files"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == pluginprobe.SandboxExecChildFlag {
		if err := pluginprobe.ExecSandboxChild(os.Args[2]); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(126)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == pluginprobe.SandboxExecNetRunnerFlag {
		if err := pluginprobe.ExecSandboxNetRunner(os.Stdout); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(126)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == files.WorkerArgument {
		if err := files.ServeWorker(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	cmd.Execute()
	os.Exit(0)
}
