// Package credentialsec holds credential lifecycle helpers that are independent
// of the web/UI layers: RFC 6238 TOTP generation and token-expiry inference.
package credentialsec

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TOTPCode is one generated time-based one-time password.
type TOTPCode struct {
	Code             string `json:"code"`
	RemainingSeconds int    `json:"remaining_seconds"`
	Period           int    `json:"period"`
	Digits           int    `json:"digits"`
	Issuer           string `json:"issuer,omitempty"`
	Account          string `json:"account,omitempty"`
}

// GenerateTOTP accepts either a raw base32 secret or an otpauth://totp/... URI.
// Defaults follow the common authenticator convention: SHA1, 6 digits, 30s.
func GenerateTOTP(secretOrURI string, now time.Time) (TOTPCode, error) {
	raw := strings.TrimSpace(secretOrURI)
	if raw == "" {
		return TOTPCode{}, errors.New("totp_secret 为空")
	}
	secret := raw
	period, digits, issuer, account := 30, 6, "", ""
	algorithm := "SHA1"
	if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
		u, err := url.Parse(raw)
		if err != nil {
			return TOTPCode{}, fmt.Errorf("解析 otpauth URI 失败: %w", err)
		}
		if !strings.EqualFold(u.Host, "totp") {
			return TOTPCode{}, errors.New("仅支持 otpauth://totp/... URI")
		}
		q := u.Query()
		secret = strings.TrimSpace(q.Get("secret"))
		if secret == "" {
			return TOTPCode{}, errors.New("otpauth URI 缺少 secret")
		}
		if v := q.Get("period"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 300 {
				period = n
			}
		}
		if v := q.Get("digits"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 6 && n <= 10 {
				digits = n
			}
		}
		if v := strings.ToUpper(strings.TrimSpace(q.Get("algorithm"))); v != "" {
			switch v {
			case "SHA1", "SHA256", "SHA512":
				algorithm = v
			}
		}
		issuer = strings.TrimPrefix(u.Path, "/")
		if i := strings.Index(issuer, ":"); i >= 0 {
			if account == "" {
				account = strings.TrimSpace(strings.TrimPrefix(issuer[i+1:], " "))
			}
			issuer = issuer[:i]
		}
		issuer = strings.TrimSpace(issuer)
		if v := q.Get("issuer"); v != "" {
			issuer = v
		}
	}
	normalized := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(secret, " ", ""), "-", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(normalized, "="))
	if err != nil || len(key) == 0 {
		return TOTPCode{}, errors.New("totp_secret 不是有效的 Base32 密钥")
	}
	var h func() hash.Hash
	switch algorithm {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	default:
		h = sha1.New
	}
	counter := uint64(now.Unix() / int64(period))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(h, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binaryCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	code := fmt.Sprintf("%0*d", digits, binaryCode%mod)
	remaining := period - int(now.Unix()%int64(period))
	if remaining <= 0 {
		remaining = period
	}
	return TOTPCode{
		Code:             code,
		RemainingSeconds: remaining,
		Period:           period,
		Digits:           digits,
		Issuer:           issuer,
		Account:          account,
	}, nil
}
