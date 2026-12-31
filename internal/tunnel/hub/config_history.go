package hub

import (
	"context"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// ConfigHistory includes the markers displayed beside the version summaries.
type ConfigHistory struct {
	Desired  int64
	Applied  int64
	Versions []store.ConfigVersionSummary
}

func (c *ConfigController) ConfigHistoryOwned(ctx context.Context, id, owner string) (ConfigHistory, error) {
	_, unlock, err := c.lockOwned(ctx, id, owner)
	if err != nil {
		return ConfigHistory{}, err
	}
	defer unlock()
	state, err := c.db.ConfigState(ctx, id)
	if err != nil {
		return ConfigHistory{}, err
	}
	versions, err := c.db.ConfigVersions(ctx, id)
	if err != nil {
		return ConfigHistory{}, err
	}
	return ConfigHistory{Desired: state.DesiredVersion, Applied: state.AppliedVersion, Versions: versions}, nil
}

// ConfigVersionOwned reads the content of one owned device version.
func (c *ConfigController) ConfigVersionOwned(ctx context.Context, id, owner string, version int64) (store.ConfigVersion, error) {
	_, unlock, err := c.lockOwned(ctx, id, owner)
	if err != nil {
		return store.ConfigVersion{}, err
	}
	defer unlock()
	return c.db.ConfigVersion(ctx, id, version)
}

// ConfigVersionsByIDOwned reads only the requested, retained versions of an
// owned device. Missing versions are omitted and results are newest first.
func (c *ConfigController) ConfigVersionsByIDOwned(ctx context.Context, id, owner string, versions []int64) ([]store.ConfigVersion, error) {
	_, unlock, err := c.lockOwned(ctx, id, owner)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return c.db.ConfigVersionsByID(ctx, id, versions)
}
