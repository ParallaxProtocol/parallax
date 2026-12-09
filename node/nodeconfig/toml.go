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
	"math/big"
	"reflect"
)

// rawConfig is Config without its methods, for UnmarshalTOML to decode into.
type rawConfig Config

// UnmarshalTOML decodes a config file onto c's current values, so a key the
// file leaves out keeps the value it had: the default, when c starts from
// Defaults. This holds inside a section the file gives too: a [Parallax.GPO]
// written by an older version lacks the settings added since, and those
// keep their defaults instead of becoming false or zero.
func (c *Config) UnmarshalTOML(unmarshal func(any) error) error {
	// Named Config so that unknown-field errors, and the deprecated fields
	// parallaxd accepts, read nodeconfig.Config.<Field>.
	type Config rawConfig
	raw := (*rawConfig)(c)
	dec := Config(*raw)
	// The decoder writes into the values pointers already point at. Those
	// can be shared, as Defaults.GPO.MaxPrice is fees.DefaultMaxPrice, so
	// give dec its own copies to write into.
	detachPointers(reflect.ValueOf(&dec).Elem())
	if err := unmarshal(&dec); err != nil {
		return err
	}
	*raw = rawConfig(dec)
	return nil
}

var bigIntType = reflect.TypeOf((*big.Int)(nil))

// detachPointers replaces every non-nil pointer reachable through the
// exported fields of the struct v with a pointer to a copy of its value.
func detachPointers(v reflect.Value) {
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() {
			return
		}
		if v.Type() == bigIntType {
			// A big.Int's digits are a slice, which a plain copy would share.
			v.Set(reflect.ValueOf(new(big.Int).Set(v.Interface().(*big.Int))))
			return
		}
		p := reflect.New(v.Type().Elem())
		p.Elem().Set(v.Elem())
		v.Set(p)
		detachPointers(p.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				detachPointers(v.Field(i))
			}
		}
	}
}
