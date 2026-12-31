package search

import (
	"context"
	"os"
	"os/exec"
	"strconv"
)

const rgInputBatchSize = 64

func runRGFileBatch(_ context.Context, executable string, args []string, inputs []rgInput, run func(*exec.Cmd, []string) error) error {
	paths := make([]string, len(inputs))
	files := make([]*os.File, len(inputs))
	for i, input := range inputs {
		paths[i] = "/proc/self/fd/" + strconv.Itoa(i+3)
		files[i] = input.file
	}
	cmd := exec.Command(executable, append(args, paths...)...)
	cmd.ExtraFiles = files
	return run(cmd, paths)
}
