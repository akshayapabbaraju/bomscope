// Command bomscope generates SBOMs for a corpus of container images with several
// generators, feeds them to BOMHort, and measures how the answers differ.
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `bomscope: same image, different SBOM.

Usage:
  bomscope corpus check [-corpus corpus.json] [-pinned]
  bomscope corpus pin   [-corpus corpus.json] [-syft image] [-trivy image]
  bomscope generate     [-corpus corpus.json] [-cache .cache] [-only id]
  bomscope stage        [-cache .cache] [-out bench/sboms]
  bomscope collect      [-api http://localhost:8080] [-out results/<date>] [-timeout 60m]
  bomscope analyze      <results dir>
  bomscope report       <results dir>

Run "bomscope <command> -h" for the flags of a command.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a command line and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	var err error
	switch args[0] {
	case "corpus":
		err = runCorpus(args[1:], stdout)
	case "generate":
		err = runGenerate(args[1:], stdout)
	case "stage":
		err = runStage(args[1:], stdout)
	case "collect":
		err = runCollect(args[1:], stdout)
	case "analyze":
		err = runAnalyze(args[1:], stdout)
	case "report":
		err = runReport(args[1:], stdout)
	default:
		fmt.Fprintf(stderr, "bomscope: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "bomscope %s: %v\n", args[0], err)
		return 1
	}
	return 0
}
