package credentialsec

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestGenerateTOTPRFC6238Vectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32("12345678901234567890")
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1234567890, "005924"},
	}
	for _, tc := range cases {
		got, err := GenerateTOTP(secret, time.Unix(tc.unix, 0).UTC())
		if err != nil {
			t.Fatalf("unix %d: %v", tc.unix, err)
		}
		if got.Code != tc.want || got.Period != 30 || got.Digits != 6 {
			t.Fatalf("unix %d: got %+v, want code %s", tc.unix, got, tc.want)
		}
	}
}

func TestGenerateTOTPParsesOtpauthURI(t *testing.T) {
	uri := "otpauth://totp/ACME:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME&digits=8&period=60"
	got, err := GenerateTOTP(uri, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if got.Issuer != "ACME" || got.Account != "alice@example.com" || got.Period != 60 || got.Digits != 8 {
		t.Fatalf("unexpected parsed TOTP metadata: %+v", got)
	}
	if len(got.Code) != 8 {
		t.Fatalf("code digits = %d, want 8: %q", len(got.Code), got.Code)
	}
}

func TestGenerateTOTPRejectsBadSecret(t *testing.T) {
	if _, err := GenerateTOTP("not-base32!!!", time.Now()); err == nil {
		t.Fatal("expected error for invalid base32 secret")
	}
}

func TestInferJWTExpiry(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","exp":1893456000}`))
	tok := header + "." + payload + ".sig"
	exp, ok := InferJWTExpiry(tok)
	if !ok || exp.Unix() != 1893456000 {
		t.Fatalf("expiry = %v ok=%v, want 1893456000", exp, ok)
	}
	if _, ok := InferJWTExpiry("not-a-jwt"); ok {
		t.Fatal("unexpected expiry for non-JWT")
	}
}
