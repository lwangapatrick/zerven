package nginx

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/lwangapatrick/zerven/v2/internal/config"
)

func TestExportedJSONConfigKeysMatchConfigOptionRegistry(t *testing.T) {
	known := config.KnownJSONKeys()
	typ := reflect.TypeFor[exportedJSONConfig]()
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		if !slices.Contains(known, tag) {
			t.Errorf("exportedJSONConfig field %s emits unknown JSON key %q (not in config.KnownJSONKeys())",
				typ.Field(i).Name, tag)
		}
	}
}
