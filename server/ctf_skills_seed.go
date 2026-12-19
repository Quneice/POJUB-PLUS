package server

import (
	"log"
	"sync"
)

var ctfSkillSeedMu sync.Mutex

// CTF skills bundled from CTF-PENTEST (skills/ctf-* + solve-challenge). They are
// enabled once for the agents that do challenge / general pentest work, mirroring
// CTF-PENTEST's seedCtfSkills: the large hack-skills vulnerability library stays
// scoped to the six phase agents / opt-in on the Skills page, while these general
// CTF entry skills are visible to the classic working agents. Users can toggle
// them off afterwards and this one-shot seed will not re-enable them.
var ctfSkillNames = []string{
	"solve-challenge",
	"ctf-web",
	"ctf-pwn",
	"ctf-reverse",
	"ctf-crypto",
	"ctf-forensics",
	"ctf-misc",
	"ctf-osint",
	"ctf-malware",
	"ctf-ai-ml",
	"ctf-writeup",
}

var ctfSkillAgentKeys = []string{"auto", "worker", "pentest", "mainagent"}

const settingCtfSkillsSeed = "ctf_skills_seed_v1"

// seedCtfSkills enables the bundled CTF skills for the classic working agents
// once. One-shot flag: a later user opt-out is never resurrected on restart.
func (s *Server) seedCtfSkills() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ctfSkillSeedMu.Lock()
	defer ctfSkillSeedMu.Unlock()
	if v, _, _ := s.m.pg.GetSetting(settingCtfSkillsSeed); v == "true" {
		return
	}
	for _, key := range ctfSkillAgentKeys {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		for _, skill := range ctfSkillNames {
			if err := s.m.pg.ToggleSkillVisibility(a.ID, skill, true); err != nil {
				log.Printf("[skill] seed %s → %s 失败: %v", skill, key, err)
			}
		}
	}
	if err := s.m.pg.SetSetting(settingCtfSkillsSeed, "true"); err != nil {
		log.Printf("[skill] 保存 CTF skill seed 标记失败: %v", err)
	}
}
