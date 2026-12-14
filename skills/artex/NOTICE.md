# ARTEX skill pack — provenance & license

The skill playbooks in this directory (`skills/artex/`) were taken from the
**ARTEX** project (https://github.com/BaaRai/ARTEX) and adapted so they load in
HUITZ's skill registry. They are the methodology/playbook content only; none of
ARTEX's application source code is used in HUITZ.

## License — IMPORTANT

ARTEX is distributed under the **GNU Affero General Public License v3.0
(AGPL-3.0)**. The full text is in `LICENSE.AGPL-3.0` in this directory.

AGPL-3.0 is a strong copyleft license. These files remain under AGPL-3.0, and
the terms travel with them: if you distribute HUITZ (or run it as a network
service) **with this skill pack included**, the AGPL's obligations apply —
notably, you must offer the corresponding source of the combined work to its
users under AGPL-3.0, and preserve these notices.

If you do not want HUITZ itself bound by AGPL-3.0, keep this pack **out** of the
distributed project and instead load it at runtime from a separate location
(HUITZ loads skills from any directory via `HUITZ_SKILLS_DIR`), or remove this
directory. HUITZ's own engine, API and web code are independent of this pack.

## Upstream attributions

Several ARTEX playbooks are themselves adapted from third parties and carry
their own attribution lines inside each `SKILL.md` (for example several are
noted as adapted from `zhaoxuya520/reverse-skill`, MIT License). Those inner
attributions are preserved as-is.

## What was changed

- Files were copied into `skills/artex/<id>/SKILL.md` unchanged in substance.
- No frontmatter rewriting was required: ARTEX uses `name:` + `description:`
  frontmatter, which HUITZ's loader already understands.
- Helper scripts, wordlists and `references/` docs that ship with a skill were
  kept alongside it so the playbook's instructions still resolve.
