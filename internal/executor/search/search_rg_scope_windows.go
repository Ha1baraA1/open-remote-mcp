package search

import (
	"context"
	"os/exec"
)

// Keep the absolute inputs well within the Windows command-line size limit.
const rgInputBatchSize = 16

func runRGFileBatch(ctx context.Context, executable string, args []string, inputs []rgInput, run func(*exec.Cmd, []string) error) error {
	paths := make([]string, 0, len(inputs))
	for _, input := range inputs {
		absolute := input.path.Abs()
		release, err := pinRGPath(ctx, absolute, input.file, input.meta)
		if err != nil {
			return err
		}
		defer release()
		paths = append(paths, absolute)
	}
	return run(exec.Command(executable, append(args, paths...)...), paths)
}
