// Copyright 2026 The Parallax Protocol Authors
// This file is part of parallax.
//
// parallax is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// parallax is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with parallax. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"testing"

	"github.com/ParallaxProtocol/parallax/v2/node/nodeconfig"
)

// TestLoadConfigV1 checks that a config file written by v1.2.1's dumpconfig
// loads: the light client settings it holds are ignored, and the settings
// added since keep their defaults.
func TestLoadConfigV1(t *testing.T) {
	cfg := prlxConfig{Parallax: nodeconfig.Defaults, Node: defaultNodeConfig()}
	if err := loadConfig("testdata/config-v1.2.1.toml", &cfg); err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if !cfg.Parallax.GPO.FloorWhenUncongested {
		t.Error("GPO.FloorWhenUncongested is false, want the default true")
	}
	if cfg.Parallax.LogQueryLimit != nodeconfig.Defaults.LogQueryLimit {
		t.Errorf("LogQueryLimit = %d, want the default %d", cfg.Parallax.LogQueryLimit, nodeconfig.Defaults.LogQueryLimit)
	}
	if len(cfg.Parallax.ParallaxDiscoveryURLs) != 1 {
		t.Errorf("ParallaxDiscoveryURLs = %v, want the file's one URL", cfg.Parallax.ParallaxDiscoveryURLs)
	}
	if cfg.Parallax.TxLookupLimit != 52560 {
		t.Errorf("TxLookupLimit = %d, want 52560 from the file", cfg.Parallax.TxLookupLimit)
	}
}
