//go:build darwin

package search

import (
	"context"
	"os/exec"
)

const rgInputBatchSize = 64

func runRGFileBatch(ctx context.Context, executable string, args []string, inputs []rgInput, run func(*exec.Cmd, []string) error) error {
	paths := make([]string, 0, len(inputs))
	for _, input := range inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		absolute := input.path.Abs()
		if err := verifyDarwinSearchFile(absolute, input.file, input.meta); err != nil {
			return err
		}
		paths = append(paths, absolute)
	}
	return run(exec.Command(executable, append(args, paths...)...), paths)
}
