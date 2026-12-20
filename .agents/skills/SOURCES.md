# Staged Agent Skills Sources & Licenses

All skills in this directory are copied as real files (no symlinks) from MIT-, Apache-2.0-, and CC-BY-SA-4.0-licensed upstream repositories at verified pinned commits (`2026-12-06`, `2026-12-08`, `2026-12-17`, and `2026-12-20`).

| # | Repository | Pinned Commit SHA | License | Installed Skills | Notes |
|---|---|---|---|---|---|
| 1 | https://github.com/mattpocock/skills | `3e16bfae7f8810fc16e49adce5e7fe0773c79762` | MIT | `codebase-design`, `domain-modeling`, `grilling`, `improve-codebase-architecture` (4) | Copied from `skills/engineering/*` and `skills/productivity/grilling` |
| 2 | https://github.com/obra/superpowers | `22f0b463e7a5e579904dd6211a520321035526f7` | MIT | `brainstorming`, `diagnosing-superpowers`, `dispatching-parallel-agents`, `executing-plans`, `finishing-a-development-branch`, `receiving-code-review`, `requesting-code-review`, `subagent-driven-development`, `systematic-debugging`, `test-driven-development`, `using-git-worktrees`, `using-superpowers`, `verification-before-completion`, `writing-plans`, `writing-skills` (15) | All skills under `skills/` |
| 3 | https://github.com/cloudflare/security-audit-skill | `ff8913ca900023b4b50b7d0db54fb9c321d7d29f` | MIT | `security-audit` (1) | Copied from `skills/security-audit/` (pinned `2026-12-17`, 65 files incl. `unit-review/`, `diff-review/`, `delegate/`, `deps/`, `examples/`); upstream `*.test.cjs` and `*.test.py` omitted |
| 4 | https://github.com/anthropics/skills | `c82f95bc9d46711013adb11f692bcd915f559ce0` | Apache-2.0 | `frontend-design` (1) | Copied from `skills/frontend-design/` (last commit touching folder: `41bbe19d1a1a7eaab5e7bb9050a417e5c6cffc8f`, pinned `2026-12-08`); verbatim `LICENSE.txt` preserved inside skill directory |
| 5 | https://github.com/trailofbits/skills | `149d7b21f4067765b82e67029730b42d228ef4b4` | CC-BY-SA-4.0 | `differential-review` (1) | Copied from `plugins/differential-review/skills/differential-review/` plus `agents/adversarial-modeler.md` (pinned `2026-12-08`); verbatim `LICENSE` preserved inside skill directory |
| 6 | https://github.com/dickwu/apple-design-skill | `eb3fb3a0dccdd957c53a48a28c258cd9163d942b` | MIT (skill/scripts; see `NOTICE.md` for Apple HIG text) | `apple-design` (1) | Copied `SKILL.md`, `LICENSE`, `NOTICE.md`, `references/`, `assets/`, and runtime `scripts/` (`check-refs.mjs`, `contrast.mjs`, `pull-hig.mjs`) at upstream `v1.2.3` (`2026-12-15`, pinned `2026-12-20`); maintainer/test files omitted (`sync-plugin.mjs`, `*.test.mjs`, `evals/`, `plugin/`, `.github/`, `.claude-plugin/`, `.agents/`, `.cursorrules`, `AGENTS.md`, `GEMINI.md`, `README.md`) |

**Total staged skills:** 23 (21 MIT, 1 Apache-2.0, 1 CC-BY-SA-4.0; Apple HIG reference pages in `apple-design/references/hig/` carry upstream attribution in `NOTICE.md` outside MIT)

---

## Upstream Licenses

### 1. `mattpocock/skills` (`3e16bfae7f8810fc16e49adce5e7fe0773c79762`)

```text
MIT License

Copyright (c) 2026 Matt Pocock

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 2. `obra/superpowers` (`22f0b463e7a5e579904dd6211a520321035526f7`)

```text
MIT License

Copyright (c) 2025 Jesse Vincent

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 3. `cloudflare/security-audit-skill` (`ff8913ca900023b4b50b7d0db54fb9c321d7d29f`)

```text
MIT License

Copyright (c) 2025-2026 Cloudflare, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 4. `anthropics/skills` (`c82f95bc9d46711013adb11f692bcd915f559ce0`)

- **License:** Apache License, Version 2.0 (January 2004)
- **Skill path:** `skills/frontend-design/` (last commit touching directory: `41bbe19d1a1a7eaab5e7bb9050a417e5c6cffc8f`, `2026-09-03`)
- **Verbatim license text:** Preserved unmodified at [`.agents/skills/frontend-design/LICENSE.txt`](frontend-design/LICENSE.txt) (`10,174` bytes, `178` lines, SHA-256 `0d542e0c8804e39aa7f37eb00da5a762149dc682d7829451287e11b938e94594`). Upstream includes no separate `NOTICE` file.
- **Skill file:** [`.agents/skills/frontend-design/SKILL.md`](frontend-design/SKILL.md) (`9,390` bytes, `72` lines, SHA-256 `d91970639e9f5c37682ac7ab60094d35f1c7c1f38d731bd56396563aee10c1d3`).

### 5. `trailofbits/skills` (`149d7b21f4067765b82e67029730b42d228ef4b4`)

- **License:** Creative Commons Attribution-ShareAlike 4.0 International (`CC-BY-SA-4.0`) — applies strictly to the vendored skill documentation under `.agents/skills/differential-review/`, separate from PeerHost's source code.
- **Skill path:** `plugins/differential-review/skills/differential-review/` plus `plugins/differential-review/agents/adversarial-modeler.md` (pinned `2026-12-08`).
- **Verbatim license text:** Preserved unmodified at [`.agents/skills/differential-review/LICENSE`](differential-review/LICENSE) (SHA-256 `7abe19ec9bb73b36141b999b861d24ad855e808bafe0f81e84cce28556f6c297`).
- **Skill file:** [`.agents/skills/differential-review/SKILL.md`](differential-review/SKILL.md) (`7,439` bytes, SHA-256 `f9af6a8193fc1a9f8ca3c54bb8d19095a5f20c9472ca6d014488bbde50b67da0`), accompanied by `methodology.md`, `adversarial.md`, `patterns.md`, `reporting.md`, `agents/adversarial-modeler.md`, `agents/openai.yaml`, and `assets/trail-of-bits-mark.svg`.

### 6. `dickwu/apple-design-skill` (`eb3fb3a0dccdd957c53a48a28c258cd9163d942b`)

- **License:** MIT License (`Copyright (c) 2026 Peilin Wu`) for the skill instructions, curated guides, web build assets, and Node scripts. As noted in upstream `NOTICE.md`, the 123 generated Apple Human Interface Guidelines pages under `references/hig/` reproduce text from `developer.apple.com` for AI-assisted design review and are not covered by the MIT License (separate from PeerHost's source code).
- **Skill path:** Root skill files copied from upstream `v1.2.3` (`2026-12-15`, pinned `2026-12-20`): `SKILL.md`, `LICENSE`, `NOTICE.md`, `references/` (7 guides/indexes + 124 files in `references/hig/`, including curated `liquid-glass.md`), `assets/` (`apple-style.css`, `exemplo.html`), and runtime `scripts/` (`check-refs.mjs`, `contrast.mjs`, `pull-hig.mjs`). Repository-only maintainer and packaging files are omitted (`sync-plugin.mjs`, `*.test.mjs`, `evals/`, `plugin/`, `.github/`, `.claude-plugin/`, `.agents/`, `.cursorrules`, `AGENTS.md`, `GEMINI.md`, `README.md`).
- **Verbatim license text:** Preserved unmodified at [`.agents/skills/apple-design/LICENSE`](apple-design/LICENSE) (`1,066` bytes, `21` lines, SHA-256 `6c57f1c4a59df247a04182c9d95a45d8e040cf6995b44f1eb51d92a02ca47365`).
- **Upstream notice:** Preserved unmodified at [`.agents/skills/apple-design/NOTICE.md`](apple-design/NOTICE.md) (`3,479` bytes, `50` lines, SHA-256 `3532e0f8b230a913d2ae966ce8852d9b9f725f3b904cd1d6daa0295cd5cfb4f0`).
- **Skill file:** [`.agents/skills/apple-design/SKILL.md`](apple-design/SKILL.md) (`33,257` bytes, `465` lines, SHA-256 `8446fe7d41594f6de41903a99965d417f092ba8ae74c227ea4cc5efa5cdca869`).
