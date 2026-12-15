package netlink

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketOffloadAttribute(test *testing.T) {
	for _, flags := range []uint8{4, 6} {
		want := XfrmOffload{Ifindex: 0x12345, Flags: flags}
		data, err := want.MarshalBinary()
		require.NoError(test, err)
		require.Equal(test, append(binary.NativeEndian.AppendUint32(nil, 0x12345), flags, 0, 0, 0), data)
		var got XfrmOffload
		require.NoError(test, got.UnmarshalBinary(data))
		require.Equal(test, want, got)
		require.Error(test, got.UnmarshalBinary(data[:5]))
		require.Error(test, got.UnmarshalBinary(append(data, 0)))
	}
	_, err := (XfrmOffload{}).MarshalBinary()
	require.Error(test, err)
}
