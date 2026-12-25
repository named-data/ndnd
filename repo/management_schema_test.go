package repo

import (
	"os"
	"path/filepath"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/security/trust_schema"
	"github.com/stretchr/testify/require"
)

func TestManagementSchema(t *testing.T) {
	name := func(s string) enc.Name {
		t.Helper()
		n, err := enc.NameFromStr(s)
		require.NoError(t, err)
		return n
	}
	cfg := DefaultConfig()
	schema, err := cfg.managementSchema()
	require.NoError(t, err)
	require.IsType(t, trust_schema.NewNullSchema(), schema)

	cfg.TrustSchema = filepath.Join(t.TempDir(), "missing.tlv")
	_, err = cfg.managementSchema()
	require.Error(t, err)
	require.NoError(t, os.WriteFile(cfg.TrustSchema, []byte{0xff}, 0600))
	_, err = cfg.managementSchema()
	require.Error(t, err)

	// Regenerate with ndnd sec compile-lvs testdata/management.trust > testdata/management.tlv
	cfg.TrustSchema = "testdata/management.tlv"
	schema, err = cfg.managementSchema()
	require.NoError(t, err)
	alice := name("/test/alice/KEY/k/issuer/v=1")
	command := name("/test/alice/32=repo")
	require.True(t, schema.Check(command, alice))
	require.False(t, schema.Check(command, name("/test/bob/KEY/k/issuer/v=1")))
	response := name("/test/repo/32=cmd/digest")
	require.True(t, schema.Check(response, name("/test/repo/KEY/k/issuer/v=1")))
	require.False(t, schema.Check(response, alice))
}
