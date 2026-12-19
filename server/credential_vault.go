package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/vault"
)

// vaultCredentialAdapter adapts vault.Store onto db.CredentialSecretVault so the
// credential center encrypts secrets at rest (XChaCha20-Poly1305) and audits
// explicit reveals. Installed on the shared *db.DB at server startup.
type vaultCredentialAdapter struct{ v *vault.Store }

func (a *vaultCredentialAdapter) SaveCredentialSecret(ctx context.Context, in db.CredentialSecretInput) (int64, error) {
	if a == nil || a.v == nil {
		return 0, errors.New("凭据保险库未初始化")
	}
	meta := json.RawMessage(`{}`)
	if trimmed := strings.TrimSpace(in.Meta); trimmed != "" && json.Valid([]byte(trimmed)) {
		meta = json.RawMessage(trimmed)
	}
	return a.v.Save(ctx, vault.SaveInput{
		TaskID: in.TaskID, AssetID: in.AssetID, Kind: in.Kind, Username: in.Account,
		Secret: in.Secret, Note: in.Note, Meta: meta,
	}, "credential-center")
}

func (a *vaultCredentialAdapter) UpdateCredentialSecret(ctx context.Context, id int64, in db.CredentialSecretInput) error {
	if a == nil || a.v == nil {
		return errors.New("凭据保险库未初始化")
	}
	return a.v.Update(ctx, id, in.Secret, "credential-center")
}

func (a *vaultCredentialAdapter) RevealCredentialSecret(ctx context.Context, id int64, actor string) (string, error) {
	if a == nil || a.v == nil {
		return "", errors.New("凭据保险库未初始化")
	}
	if strings.TrimSpace(actor) == "" {
		actor = "admin"
	}
	it, err := a.v.Reveal(ctx, id, -1, actor)
	if err != nil {
		return "", err
	}
	if it == nil {
		return "", sqlErrNoRows
	}
	return it.Secret, nil
}

func (a *vaultCredentialAdapter) DeleteCredentialSecret(ctx context.Context, id int64, actor string) error {
	if a == nil || a.v == nil {
		return nil
	}
	return a.v.Delete(ctx, id, actor)
}

var sqlErrNoRows = errors.New("凭据保险库中不存在对应密文")

// wireCredentialVault installs the vault-backed secret store and runs one-shot
// migrations (legacy plaintext rows → vault; credential intel backfill).
// Safe to call when vault is unavailable (no-op).
func (s *Server) wireCredentialVault() {
	if s == nil || s.vault == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.m.pg.SetCredentialSecretVault(&vaultCredentialAdapter{v: s.vault})
	pg := s.m.pg
	as := s.assetStore()
	s.goBackground(func() {
		ctx := s.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		for i := 0; i < 20; i++ {
			n, err := as.MigratePlaintextCredentialsToVault(ctx)
			if err != nil {
				log.Printf("[credentials] 明文凭据迁移 vault 失败: %v", err)
				break
			}
			if n > 0 {
				log.Printf("[credentials] migrated %d plaintext credential(s) into vault", n)
			}
			if n == 0 {
				break
			}
		}
		// 内外网资产层级：启动时把存量资产按已登记网段归一次段。幂等的一条 SQL，
		// 库里没有网段时直接返回。每次启动都跑，不设 flag——升级后新登记的网段
		// 也要能覆盖早于它写入的资产。
		if changed, err := pg.AutoAssignSegmentMembership(0); err != nil {
			log.Printf("[network] 启动时的归段回填失败: %v", err)
		} else if changed > 0 {
			log.Printf("[network] 启动时的归段回填：%d 条资产", changed)
		}
		const flag = "credential_center_intel_backfill_v1"
		if v, _, _ := pg.GetSetting(flag); v == "true" {
			return
		}
		n, err := as.BackfillCredentialsFromCredentialIntel()
		if err != nil {
			log.Printf("[credentials] credential intel backfill failed: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[credentials] backfilled %d credential(s) from intel center", n)
		}
		_ = pg.SetSetting(flag, "true")
	})
}
