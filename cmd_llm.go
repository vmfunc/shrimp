package main

import (
	"flag"
	"fmt"

	"github.com/vmfunc/shrimp/internal/llm"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

const llmUsage = `usage: shrimp llm <up|down|opencode|url> [flags] [-- opencode args]

Local models on a VM, so semantic queries and opencode spend no paid tokens.

  up        start ollama on the VM and pull --model; its OpenAI-compatible API
            is published at %s
  down      stop it (pulled models are kept)
  opencode  run opencode on the VM, using only that model; arguments after --
            go to opencode, e.g. -- run "explain tcId 168 of ecdsa"
  url       print the API's URL, for query --llm or any OpenAI-compatible client

flags:
`

func cmdLLM(args []string) error {
	fs := flag.NewFlagSet("llm", flag.ExitOnError)
	on := fs.String("on", "vm://colima", "machine to run on, as a vm:// address")
	model := fs.String("model", llm.DefaultModel, "ollama model to serve")
	work := fs.String("work", "", "with opencode: directory to copy in as its working tree")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), llmUsage, llm.URL())
		fs.PrintDefaults()
	}
	if len(args) == 0 {
		fs.Usage()
		return fmt.Errorf("want a subcommand")
	}
	sub := args[0]
	pos := parse(fs, args[1:])
	host, err := vmaddr.Parse(*on)
	if err != nil {
		return err
	}
	if host.Kind() != "host" {
		return fmt.Errorf("--on %s: want a machine, as in vm://colima", *on)
	}
	switch sub {
	case "up":
		if err := llm.Up(host, *model); err != nil {
			return err
		}
		fmt.Printf("%s serves %s at %s\n", host, *model, llm.URL())
		fmt.Printf("  query --llm %s --model %s <db> <sql>\n", llm.URL(), *model)
		return nil
	case "down":
		return llm.Down(host)
	case "url":
		fmt.Println(llm.URL())
		return nil
	case "opencode":
		return llm.Opencode(host, *model, *work, pos)
	}
	fs.Usage()
	return fmt.Errorf("unknown subcommand %q", sub)
}
