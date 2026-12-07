package otp_test

import (
	"testing"

	"github.com/elpasaporte/mudanza/internal/domain/otp"
	"github.com/elpasaporte/mudanza/internal/domain/secret"
)

func TestURI(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in     string
		params otp.Params
		want   string
		ok     bool
	}{
		{" otpauth://totp/x?secret=ABC \n", otp.Params{}, "otpauth://totp/x?secret=ABC", true},
		{"OTPAUTH://totp/x?secret=ABC", otp.Params{}, "OTPAUTH://totp/x?secret=ABC", true},
		{
			"jbsw y3dp ehpk 3pxp",
			otp.Params{Issuer: "Example Co", Account: "alice@example.com"},
			"otpauth://totp/Example%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example+Co", true,
		},
		{
			"JBSWY3DPEHPK3PXP====",
			otp.Params{Account: "a", Algorithm: "sha256", Digits: 8, Period: 60},
			"otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60", true,
		},
		{
			"JBSWY3DPEHPK3PXP",
			otp.Params{Account: "a", Algorithm: "sha1", Digits: 6, Period: 30},
			"otpauth://totp/a?secret=JBSWY3DPEHPK3PXP", true,
		},
		{"steam://ABCDEF", otp.Params{}, "", false},
		{"not base32 1", otp.Params{}, "", false},
		{"  ", otp.Params{}, "", false},
	}
	for _, c := range cases {
		got, ok := otp.URI(secret.Bytes(c.in), c.params)
		if string(got) != c.want || ok != c.ok {
			t.Errorf("URI(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}
