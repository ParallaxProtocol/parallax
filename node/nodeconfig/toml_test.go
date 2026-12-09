// Copyright 2026 The Parallax Protocol Authors
// This file is part of the parallax library.
//
// The parallax library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The parallax library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the parallax library. If not, see <http://www.gnu.org/licenses/>.

package nodeconfig

import (
	"bytes"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/ParallaxProtocol/parallax/v2/policy/fees"
	"github.com/naoina/toml"
)

// tomlSettings keys TOML by Go field name, as parallaxd's config files do.
var tomlSettings = toml.Config{
	NormFieldName: func(rt reflect.Type, key string) string { return key },
	FieldToKey:    func(rt reflect.Type, field string) string { return field },
}

// tomlFile wraps Config as the config file's [Parallax] section.
type tomlFile struct {
	Parallax Config
}

// decode decodes src onto a copy of Defaults.
func decode(t *testing.T, src string) Config {
	t.Helper()
	file := tomlFile{Parallax: Defaults}
	if err := tomlSettings.NewDecoder(strings.NewReader(src)).Decode(&file); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return file.Parallax
}

// TestUnmarshalKeepsDefaultsInGivenSection checks that a section written
// before a setting existed, as v1.2's [Parallax.GPO] was before
// FloorWhenUncongested, keeps that setting's default.
func TestUnmarshalKeepsDefaultsInGivenSection(t *testing.T) {
	cfg := decode(t, `
[Parallax.GPO]
Blocks = 30
Percentile = 60
MaxHeaderHistory = 1024
MaxBlockHistory = 1024
MaxPrice = 1000000000000
IgnorePrice = 2
EnableSmartFeeEstimator = true
`)
	if cfg.GPO.Blocks != 30 {
		t.Errorf("Blocks = %d, want 30 from the file", cfg.GPO.Blocks)
	}
	if !cfg.GPO.FloorWhenUncongested {
		t.Error("FloorWhenUncongested is false, want the default true for a key the file leaves out")
	}
	if cfg.TxPool.PriceLimit != Defaults.TxPool.PriceLimit {
		t.Errorf("TxPool.PriceLimit = %d, want the default %d for a section the file leaves out", cfg.TxPool.PriceLimit, Defaults.TxPool.PriceLimit)
	}
}

// TestUnmarshalHonoursExplicitZero checks that a setting the file turns off
// stays off.
func TestUnmarshalHonoursExplicitZero(t *testing.T) {
	cfg := decode(t, "[Parallax.GPO]\nFloorWhenUncongested = false\n")
	if cfg.GPO.FloorWhenUncongested {
		t.Error("FloorWhenUncongested is true, want false as the file sets it")
	}
}

// TestUnmarshalLeavesDefaultsAlone checks that decoding a value into a
// pointer field does not write through to the value Defaults shares.
func TestUnmarshalLeavesDefaultsAlone(t *testing.T) {
	before := new(big.Int).Set(fees.DefaultMaxPrice)
	minerBefore := new(big.Int).Set(Defaults.Miner.GasPrice)

	cfg := decode(t, "[Parallax.GPO]\nMaxPrice = 5\n\n[Parallax.Miner]\nGasPrice = 7\n")
	if cfg.GPO.MaxPrice.Int64() != 5 || cfg.Miner.GasPrice.Int64() != 7 {
		t.Fatalf("decoded MaxPrice %v, GasPrice %v, want 5 and 7", cfg.GPO.MaxPrice, cfg.Miner.GasPrice)
	}
	if fees.DefaultMaxPrice.Cmp(before) != 0 || Defaults.GPO.MaxPrice.Cmp(before) != 0 {
		t.Errorf("fees.DefaultMaxPrice changed to %v, want %v", fees.DefaultMaxPrice, before)
	}
	if Defaults.Miner.GasPrice.Cmp(minerBefore) != 0 {
		t.Errorf("Defaults.Miner.GasPrice changed to %v, want %v", Defaults.Miner.GasPrice, minerBefore)
	}
}

// TestUnmarshalDiscoveryURLsKey checks that the discovery URLs keep the key
// existing config files use.
func TestUnmarshalDiscoveryURLsKey(t *testing.T) {
	cfg := decode(t, "[Parallax]\nEthDiscoveryURLs = [\"enrtree://x@example.org\"]\n")
	if want := []string{"enrtree://x@example.org"}; !reflect.DeepEqual(cfg.ParallaxDiscoveryURLs, want) {
		t.Errorf("ParallaxDiscoveryURLs = %v, want %v", cfg.ParallaxDiscoveryURLs, want)
	}
}

// TestMarshalRoundTrip checks that a dumped config loads back unchanged.
func TestMarshalRoundTrip(t *testing.T) {
	out, err := tomlSettings.Marshal(tomlFile{Parallax: Defaults})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(out), "EthDiscoveryURLs") || !strings.Contains(string(out), "FloorWhenUncongested = true") {
		t.Fatalf("dump lacks expected keys:\n%s", out)
	}
	var file tomlFile
	if err := tomlSettings.NewDecoder(bytes.NewReader(out)).Decode(&file); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(file.Parallax.GPO, Defaults.GPO) {
		t.Errorf("GPO after round trip = %+v, want %+v", file.Parallax.GPO, Defaults.GPO)
	}
}
