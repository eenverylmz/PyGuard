package main

import (
	"os/exec"
)

func main() {
	exec.Command("sh", "-c", "id").Run() // should trigger injection pattern
}
