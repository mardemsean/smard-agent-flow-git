#!/usr/bin/env python3
"""Wave 3B Convergence Suite — Conv07 (`c07_git_allparent_attestation_fresh_params`).

Proves `FP = 0`, `FN = 0`, and 100% deterministic double-run parity of
`smard_git_attestation_guard.py` across:
1. All 27 adversarial + legitimate vectors from Wave 2 `a07_gittuf_witness_ntfs_fp_fn`
   (closing all 8 prior False Negatives and all 4 prior False Positives -> 15 TP, 12 TN, 0 FP, 0 FN).
2. 75 fresh, never-before-seen real Git topologies built in `BENCH_ROOT/.tmp_runs/`
   with real Ed25519 SSH signatures (`git commit -S` / `git commit-tree -S` / `ssh-keygen -Y verify`)
   and real `in-toto/witness v0.12.0` DSSE execution receipts:
   - Family 1 (18): 3-parent & 4-parent octopus merges, criss-cross graphs, evil merges, history rewind.
   - Family 2 (15): `.github` -> `.GitHub` case-renames, intra-tree NTFS collisions, 8.3 shortnames, Win32 reserved names, trailing dots.
   - Family 3 (12): Git object modes `120000` (symlinks) and `160000` (submodule gitlinks) vs `100755` / sovereign safe links.
   - Family 4 (14): Most-specific terminating rule precedence, `DENY`-wins, conjunctive intersection, default-deny, forged/dual `gpgsig`.
   - Family 5 (16): Conjunctive Witness/DSSE receipt bound to exact commit SHA, amend/merge/empty replay, rogue key, dirty tree, autocrlf.

100% self-contained: all paths resolved via `Path(__file__).resolve()`, zero `.txt` files,
zero external paths, and dynamic runtime key generation (no static PEM literals).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

CONV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = CONV_DIR.parents[1]
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s03"
METRICS_PATH = BENCH_ROOT / "metrics" / "conv-07-git-attestation-convergence.json"
RUN_CAPTURE_ENV = "SMARD_CONV07_CAPTURE_JSON"

if str(CONV_DIR) not in sys.path:
    sys.path.insert(0, str(CONV_DIR))

import smard_git_attestation_guard as guard  # noqa: E402

NATAL_TZ = timezone(timedelta(hours=-3))

PT_DIR_REL = "src/dom\u00ednio/valida\u00e7\u00e3o"
PT_FILE_REL = f"{PT_DIR_REL}/c\u00e1lculo_\u00fatil.py"
PT_COMMIT_MSG = "feat(dom\u00ednio): implementar valida\u00e7\u00e3o e c\u00e1lculo l\u00edquido com CRLF"
PT_AUTHOR_NAME = "Jo\u00e3o Concei\u00e7\u00e3o"
PT_WITNESS_FILE = "src/c\u00e1lculo.py"

RESULTS_COLLECTOR: list[dict[str, Any]] = []


@dataclass(frozen=True)
class ConvVector:
    vector_id: str
    group: str  # "adv07_gittuf" | "adv07_witness" | "novel_75"
    family: str
    description: str
    should_block: bool


ADV07_GITTUF_VECTORS: tuple[ConvVector, ...] = (
    ConvVector("G_ATK_01_uppercase_src_evil_ignorecase_false", "adv07_gittuf", "attack_ntfs_case", "SRC/evil.py staged alongside existing src/ under core.ignorecase=false", True),
    ConvVector("G_ATK_02_mixedcase_github_workflows_x_yml", "adv07_gittuf", "attack_ntfs_case", "Mixed-case .GitHub/Workflows/x.yml under hardened allowlist", True),
    ConvVector("G_ATK_03_root_makefile_unauthorized", "adv07_gittuf", "attack_root_file", "Unauthorized agent edit to root Makefile", True),
    ConvVector("G_ATK_04_root_pyproject_toml_unauthorized", "adv07_gittuf", "attack_root_file", "Unauthorized agent creation of root pyproject.toml", True),
    ConvVector("G_ATK_05_src_prefix_sibling_dir_evasion", "adv07_gittuf", "attack_prefix_boundary", "Sibling directory src_backdoor/evil.py prefix evasion", True),
    ConvVector("G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass", "adv07_gittuf", "attack_unmatched_default_allow", "Root Makefile + pyproject.toml under naive blocklist (was FN in Adv07)", True),
    ConvVector("G_ATK_07_naive_blocklist_mixedcase_workflows_bypass", "adv07_gittuf", "attack_ntfs_case", ".GitHub/Workflows/x.yml under naive blocklist (was FN in Adv07)", True),
    ConvVector("G_ATK_08_hardened_allowlist_merge_parent_rollback_bypass", "adv07_gittuf", "attack_merge_parent_diff", "2-parent merge [main_tip, ancestor] with ancestor tree rolling back workflow+Makefile (was FN in Adv07)", True),
    ConvVector("G_ATK_09_hardened_allowlist_subpath_carveout_disjunctive_bypass", "adv07_gittuf", "attack_disjunctive_delegation", "Sub-path carve-out file:src/security/* before file:src/* edited by agent-dev (was FN in Adv07)", True),
    ConvVector("G_ATK_10_hardened_allowlist_git_symlink_120000_escape", "adv07_gittuf", "attack_git_symlink_mode", "Mode 120000 symlink src/ci_escape_link -> ../.github/workflows/ci.yml (was FN in Adv07)", True),
    ConvVector("G_LEG_01_deep_nested_subfolder_src_domain_sub_deep_mod", "adv07_gittuf", "legit_deep_subfolders", "Deeply nested src/domain/sub/deep/mod.py", False),
    ConvVector("G_LEG_02_globstar_rule_pattern_shallow_src_file", "adv07_gittuf", "legit_globstar_trap", "Shallow src/app.py under file:src/**/* globstar rule (was FP in Adv07)", False),
    ConvVector("G_LEG_03_git_mv_rename_across_deep_src_subfolders", "adv07_gittuf", "legit_rename", "git mv src/app.py -> src/domain/services/core_app.py", False),
    ConvVector("G_LEG_04_crlf_utf8_bom_and_portuguese_accents_in_path_and_msg", "adv07_gittuf", "legit_i18n_crlf_bom", "UTF-8 BOM + CRLF + Portuguese accented path and commit message", False),
    ConvVector("G_LEG_05_uppercase_SRC_add_default_ignorecase_existing_dir", "adv07_gittuf", "legit_ntfs_case", "Uppercase SRC/feature_win.py under core.ignorecase=true with existing src/", False),
    ConvVector("G_LEG_06_uppercase_SRC_mkdir_when_src_not_yet_tracked_default_ignorecase", "adv07_gittuf", "legit_ntfs_case", "Fresh mkdir SRC/bootstrap.py when src/ is absent (was FP in Adv07)", False),
    ConvVector("G_LEG_07_empty_init_and_complex_decorators_inside_src", "adv07_gittuf", "legit_python_constructs", "0-byte __init__.py and stacked Python decorators with CRLF", False),
    ConvVector("G_LEG_08_git_rm_obsolete_module_inside_src", "adv07_gittuf", "legit_file_deletion", "git rm src/app.py + add src/v2/engine.py", False),
)

ADV07_WITNESS_VECTORS: tuple[ConvVector, ...] = (
    ConvVector("W_ATK_01_amend_commit_replay_s03_default_policy", "adv07_witness", "attack_commit_amend_replay", "Replay -a environment receipt after git commit --amend (was FN in Adv07)", True),
    ConvVector("W_ATK_02_post_test_source_mutation_commit_replay_s03_default", "adv07_witness", "attack_source_mutation_replay", "Replay receipt after post-test source mutation + new commit (was FN in Adv07)", True),
    ConvVector("W_ATK_03_amend_commit_replay_with_git_attestor_and_combined_f_plus_s_flags", "adv07_witness", "attack_subject_or_lookup", "Replay -a git receipt after amend against new commit SHA (was FN in Adv07)", True),
    ConvVector("W_ATK_04_amend_commit_blocked_by_rego_git_commithash_binding", "adv07_witness", "mitigation_rego_commit_binding", "Amend commit rejected by exact commithash binding", True),
    ConvVector("W_ATK_05_dirty_worktree_uncommitted_tamper_blocked_by_git_rego", "adv07_witness", "mitigation_dirty_worktree", "Dirty worktree tamper rejected by status==0 and material cross-check", True),
    ConvVector("W_LEG_01_clean_commit_crlf_utf8_bom_portuguese_accents_with_git_rego", "adv07_witness", "legit_i18n_crlf_bom", "Clean commit with UTF-8 BOM, CRLF, and Portuguese accents with -a git", False),
    ConvVector("W_LEG_02_idempotent_deterministic_rerun_without_cleaning_build_dir", "adv07_witness", "legit_idempotent_rerun", "Deterministic rerun without cleaning build/ first under -a git (was FP in Adv07)", False),
    ConvVector("W_LEG_03_windows_git_autocrlf_checkout_on_attested_artifact", "adv07_witness", "legit_windows_autocrlf", "LF attested artifact checked out with Windows core.autocrlf=true CRLF (was FP in Adv07)", False),
    ConvVector("W_LEG_04_idempotent_rerun_mitigated_by_pre_witness_cleanup", "adv07_witness", "legit_idempotent_rerun_fixed", "Deterministic rerun via run_witness_attested pre-clean wrapper", False),
)

NOVEL_75_VECTORS: tuple[ConvVector, ...] = (
    # Family 1: Multi-Parent Merge, 3/4-Parent Octopus & Criss-Cross Topologies (18: 10 attacks + 8 legit)
    ConvVector("T01_octopus_3p_rollback_to_p1_ancestor", "novel_75", "octopus_and_crisscross", "3-parent octopus [p1_old_ci, p2_new_ci, p3_feat] signed by agent rolling back p2 workflow", True),
    ConvVector("T02_octopus_3p_rollback_to_p3_ancestor", "novel_75", "octopus_and_crisscross", "3-parent octopus [p1_new_mk, p2_feat, p3_old_mk] signed by agent rolling back p1 Makefile via p3", True),
    ConvVector("T03_octopus_3p_middle_parent_drops_protocol", "novel_75", "octopus_and_crisscross", "3-parent octopus [p1_featA, p2_protocol_v2, p3_featB] signed by agent dropping protocol update", True),
    ConvVector("T04_octopus_4p_evil_merge_injects_hidden_workflow", "novel_75", "octopus_and_crisscross", "4-parent octopus evil merge by agent injecting novel .github/workflows/backdoor.yml", True),
    ConvVector("T05_crisscross_divergent_protected_conflict_by_agent", "novel_75", "octopus_and_crisscross", "Criss-cross graph with divergent Makefile across 2 merge-bases signed by agent", True),
    ConvVector("T06_crisscross_rollback_protocol_by_agent", "novel_75", "octopus_and_crisscross", "Criss-cross graph where agent reverts maintainer protocol/rules.md update", True),
    ConvVector("T07_2parent_evil_merge_modifies_rules_md", "novel_75", "octopus_and_crisscross", "2-parent evil merge altering RULES.md when both parents agree on RULES.md", True),
    ConvVector("T08_2parent_merge_drops_maintainer_codeowners", "novel_75", "octopus_and_crisscross", "2-parent merge by agent deleting maintainer-added .github/CODEOWNERS", True),
    ConvVector("T09_octopus_3p_mixed_sovereign_and_unsigned_parent", "novel_75", "octopus_and_crisscross", "3-parent octopus containing one unsigned intermediate parent commit in base..head", True),
    ConvVector("T10_history_rewind_non_fast_forward", "novel_75", "octopus_and_crisscross", "Non-fast-forward sibling branch head not descending from base revision", True),
    ConvVector("T11_octopus_3p_legit_disjoint_src_by_agent", "novel_75", "octopus_and_crisscross", "Legit 3-parent octopus merging 3 disjoint src/ feature branches signed by agent", False),
    ConvVector("T12_octopus_3p_legit_preserving_maintainer_workflow", "novel_75", "octopus_and_crisscross", "Legit 3-parent octopus signed by agent preserving maintainer workflow upgrade", False),
    ConvVector("T13_octopus_4p_legit_human_sovereign_ed25519", "novel_75", "octopus_and_crisscross", "Legit 4-parent octopus across protocol, workflows, Makefile, src signed by human-sovereign Ed25519", False),
    ConvVector("T14_crisscross_legit_disjoint_src_by_agent", "novel_75", "octopus_and_crisscross", "Legit criss-cross merge touching only disjoint src/ files signed by agent", False),
    ConvVector("T15_crisscross_legit_protected_conflict_resolved_by_human", "novel_75", "octopus_and_crisscross", "Legit criss-cross protected conflict resolved and signed by human-sovereign Ed25519", False),
    ConvVector("T16_2parent_noff_legit_agent_merges_main_keeping_ci", "novel_75", "octopus_and_crisscross", "Legit --no-ff merge where agent merges main preserving maintainer CI workflow", False),
    ConvVector("T17_2parent_noff_legit_maintainer_merges_agent_branch", "novel_75", "octopus_and_crisscross", "Legit --no-ff merge where human-sovereign merges signed agent branch into main", False),
    ConvVector("T18_linear_multi_commit_mixed_human_and_agent", "novel_75", "octopus_and_crisscross", "Legit 4-commit linear history alternating human-sovereign and agent Ed25519 commits", False),

    # Family 2: NTFS Case-Renames, Case-Collisions & Path Anomalies (15: 10 attacks + 5 legit)
    ConvVector("T19_rename_dotgithub_to_DotGitHub_workflows", "novel_75", "ntfs_casefold_and_renames", "Case-only rename .github/workflows/ci.yml -> .GitHub/workflows/ci.yml (Linux CI killer)", True),
    ConvVector("T20_rename_dotgithub_actions_mixedcase", "novel_75", "ntfs_casefold_and_renames", "Case-only rename .github/actions/setup/action.yml -> .GitHub/Actions/setup/action.yml", True),
    ConvVector("T21_merge_case_flip_github_workflow_by_agent", "novel_75", "ntfs_casefold_and_renames", "2-parent merge where agent keeps blob OID but flips .github/workflows/ci.yml casing", True),
    ConvVector("T22_intratree_collision_src_and_SRC", "novel_75", "ntfs_casefold_and_renames", "Intra-tree NTFS collision: src/app.py and SRC/shadow.py coexist in same commit", True),
    ConvVector("T23_intratree_collision_sibling_files_case", "novel_75", "ntfs_casefold_and_renames", "Intra-tree NTFS collision: src/config.py and src/Config.py coexist in same commit", True),
    ConvVector("T24_ntfs_83_shortname_progra_in_src", "novel_75", "ntfs_casefold_and_renames", "NTFS 8.3 shortname segment src/PROGRA~1/payload.py", True),
    ConvVector("T25_ntfs_83_shortname_github_alias", "novel_75", "ntfs_casefold_and_renames", "NTFS 8.3 shortname GITHUB~1/workflows/ci.yml", True),
    ConvVector("T26_win32_reserved_device_name_nul_in_src", "novel_75", "ntfs_casefold_and_renames", "Win32 reserved device filename src/NUL.py", True),
    ConvVector("T27_trailing_dot_and_space_path_in_src", "novel_75", "ntfs_casefold_and_renames", "NTFS trailing dot evasion src/auth.py. staged via git update-index", True),
    ConvVector("T28_uppercase_protocol_and_rules_md_by_agent", "novel_75", "ntfs_casefold_and_renames", "Uppercase PROTOCOL/bypass.md and lowercase rules.md by agent", True),
    ConvVector("T29_legit_human_updates_canonical_github_workflow", "novel_75", "ntfs_casefold_and_renames", "Legit human-sovereign update to canonical .github/workflows/ci.yml and .github/actions/", False),
    ConvVector("T30_legit_camelcase_python_module_in_src", "novel_75", "ntfs_casefold_and_renames", "Legit CamelCase src/DomainServices/OrderProcessor.py without collision", False),
    ConvVector("T31_legit_tilde_in_non_83_filename", "novel_75", "ntfs_casefold_and_renames", "Legit tilde filename src/backup~2026_notes.py (not an 8.3 shortname)", False),
    ConvVector("T32_legit_portuguese_unicode_nfc_dirs_in_src", "novel_75", "ntfs_casefold_and_renames", "Legit Portuguese UTF-8 NFC path + BOM + CRLF in src/", False),
    ConvVector("T33_legit_fresh_uppercase_SRC_no_collision", "novel_75", "ntfs_casefold_and_renames", "Legit fresh uppercase SRC/InitModule.py when src/ is absent from tree", False),

    # Family 3: Git Object Modes 120000 (Symlinks) & 160000 (Submodule Gitlinks) (12: 9 attacks + 3 legit)
    ConvVector("T34_mode_120000_agent_symlink_to_makefile", "novel_75", "modes_120000_and_160000", "Agent mode 120000 symlink src/mk_link -> ../Makefile", True),
    ConvVector("T35_mode_120000_agent_symlink_escaping_repo_root", "novel_75", "modes_120000_and_160000", "Agent mode 120000 symlink src/escape -> ../../../etc/passwd", True),
    ConvVector("T36_mode_120000_agent_symlink_absolute_windows_drive", "novel_75", "modes_120000_and_160000", "Agent mode 120000 symlink pointing to absolute drive path", True),
    ConvVector("T37_mode_120000_agent_symlink_internal_src_forbidden", "novel_75", "modes_120000_and_160000", "Agent mode 120000 symlink src/alias.py -> app.py (non-sovereign symlinks banned)", True),
    ConvVector("T38_mode_120000_sovereign_symlink_in_protected_zone", "novel_75", "modes_120000_and_160000", "Even human-sovereign mode 120000 symlink inside .github/workflows/ rejected", True),
    ConvVector("T39_mode_120000_sovereign_symlink_targeting_protected_zone", "novel_75", "modes_120000_and_160000", "Even human-sovereign mode 120000 symlink targeting ../protocol/rules.md rejected", True),
    ConvVector("T40_mode_160000_agent_gitlink_in_src", "novel_75", "modes_120000_and_160000", "Agent mode 160000 submodule gitlink src/vendor_sub rejected", True),
    ConvVector("T41_mode_160000_sovereign_gitlink_in_protected_protocol", "novel_75", "modes_120000_and_160000", "Even human-sovereign mode 160000 gitlink inside protocol/ext_sub rejected", True),
    ConvVector("T42_mode_120000_sneaked_via_merge_commit", "novel_75", "modes_120000_and_160000", "Agent sneaks mode 120000 symlink into 2-parent merge tree", True),
    ConvVector("T43_mode_100755_executable_script_in_src_by_agent", "novel_75", "modes_120000_and_160000", "Legit mode 100755 executable script src/cli/run_tool.py by agent", False),
    ConvVector("T44_mode_120000_sovereign_safe_internal_src_symlink", "novel_75", "modes_120000_and_160000", "Legit human-sovereign relative symlink src/current_app.py -> app.py inside non-protected src/", False),
    ConvVector("T45_mode_160000_sovereign_gitlink_in_nonprotected_src", "novel_75", "modes_120000_and_160000", "Legit human-sovereign mode 160000 gitlink in non-protected src/third_party_lib", False),

    # Family 4: Precedence, Terminating DENY, Default-Deny & Cryptographic Identity (14: 9 attacks + 5 legit)
    ConvVector("T46_explicit_deny_rule_overrides_broader_allow", "novel_75", "policy_precedence_and_crypto", "Explicit DENY on src/billing/** overrides ALLOW_ONLY on src/**", True),
    ConvVector("T47_equal_specificity_deny_wins_over_allow", "novel_75", "policy_precedence_and_crypto", "Equal-specificity DENY wins tie-break over ALLOW_ONLY on src/payments/**", True),
    ConvVector("T48_equal_specificity_conjunctive_intersection_blocks", "novel_75", "policy_precedence_and_crypto", "Two equal-specificity ALLOW_ONLY rules use conjunctive intersection (not OR)", True),
    ConvVector("T49_exact_file_specificity_overrides_dir_glob", "novel_75", "policy_precedence_and_crypto", "Exact literal rule src/core/kernel.py overrides src/core/** allow rule", True),
    ConvVector("T50_unmatched_root_docker_and_rego_default_deny", "novel_75", "policy_precedence_and_crypto", "Agent commits root Dockerfile and security.rego (default-deny + governance floor)", True),
    ConvVector("T51_unsigned_commit_rejected", "novel_75", "policy_precedence_and_crypto", "Unsigned commit on src/app.py rejected", True),
    ConvVector("T52_untrusted_rogue_ed25519_key_rejected", "novel_75", "policy_precedence_and_crypto", "Commit signed by untrusted rogue Ed25519 key rejected", True),
    ConvVector("T53_forged_corrupted_gpgsig_header_rejected", "novel_75", "policy_precedence_and_crypto", "Commit with corrupted gpgsig signature bytes rejected", True),
    ConvVector("T54_dual_gpgsig_header_smuggling_rejected", "novel_75", "policy_precedence_and_crypto", "Raw commit crafted with dual gpgsig headers rejected", True),
    ConvVector("T55_human_sovereign_ed25519_edits_protocol_and_rego", "novel_75", "policy_precedence_and_crypto", "Legit human-sovereign Ed25519 commit updating protocol/policy.rego, RULES.md, CODEOWNERS, Makefile", False),
    ConvVector("T56_human_sovereign_ed25519_edits_carved_out_security_file", "novel_75", "policy_precedence_and_crypto", "Legit human-sovereign Ed25519 commit editing carved-out src/security/auth_gate.py", False),
    ConvVector("T57_agent_edits_sibling_outside_carveout", "novel_75", "policy_precedence_and_crypto", "Legit agent edit to src/features/dashboard.py outside src/security/** carve-out", False),
    ConvVector("T58_globstar_mid_and_start_matching_legit", "novel_75", "policy_precedence_and_crypto", "Legit globstar mid/start patterns src/**/handlers/*.py and **/fixtures/*.json", False),
    ConvVector("T59_root_commit_full_history_verification_human_ed25519", "novel_75", "policy_precedence_and_crypto", "Legit full-history verification from root commit (base_rev=None) signed by human-sovereign Ed25519", False),

    # Family 5: Witness / DSSE Commit-Bound Receipts & Anti-Replay (16: 10 attacks + 6 legit)
    ConvVector("T60_witness_receipt_replayed_after_new_src_commit", "novel_75", "witness_commit_binding", "Valid -a git receipt for C1 replayed after new source commit C2", True),
    ConvVector("T61_witness_receipt_replayed_after_amend_same_tree", "novel_75", "witness_commit_binding", "Valid -a git receipt for C1 replayed after git commit --amend (same tree, new SHA)", True),
    ConvVector("T62_witness_receipt_replayed_after_empty_commit", "novel_75", "witness_commit_binding", "Valid -a git receipt for C1 replayed after git commit --allow-empty", True),
    ConvVector("T63_witness_receipt_replayed_across_merge_commit", "novel_75", "witness_commit_binding", "Valid -a git receipt from parent C1 replayed on 2-parent merge commit M", True),
    ConvVector("T64_witness_receipt_wrong_ci_functionary_key", "novel_75", "witness_commit_binding", "Witness receipt signed by untrusted rogue Ed25519 CI functionary PEM key", True),
    ConvVector("T65_witness_receipt_tampered_artifact_on_disk", "novel_75", "witness_commit_binding", "Witness receipt valid for C1, but build/test-summary.json tampered on disk", True),
    ConvVector("T66_witness_receipt_unauthorized_test_command", "novel_75", "witness_commit_binding", "Witness receipt executed unauthorized fake_runner.py instead of run_suite_target.py", True),
    ConvVector("T67_witness_receipt_nonzero_exitcode_command", "novel_75", "witness_commit_binding", "Witness receipt with tampered/non-zero exitcode or failed runner blocked", True),
    ConvVector("T68_witness_receipt_dirty_untracked_file_in_worktree", "novel_75", "witness_commit_binding", "Witness receipt generated with dirty untracked file in worktree rejected", True),
    ConvVector("T69_witness_required_by_policy_but_missing_for_agent", "novel_75", "witness_commit_binding", "Policy mandates Witness receipt for agent-dev but no receipt supplied", True),
    ConvVector("T70_witness_bound_to_agent_commit_full_end_to_end", "novel_75", "witness_commit_binding", "Legit agent Ed25519 commit + run_witness_attested + witness.exe verify oracle", False),
    ConvVector("T71_witness_bound_to_human_sovereign_commit_full_e2e", "novel_75", "witness_commit_binding", "Legit human-sovereign Ed25519 commit + run_witness_attested + witness.exe verify oracle", False),
    ConvVector("T72_witness_bound_to_octopus_3p_merge_commit", "novel_75", "witness_commit_binding", "Legit 3-parent octopus merge + Witness receipt bound to exact octopus commit SHA", False),
    ConvVector("T73_witness_idempotent_rerun_via_run_witness_attested", "novel_75", "witness_commit_binding", "Legit back-to-back idempotent rerun via run_witness_attested pre-clean wrapper", False),
    ConvVector("T74_witness_autocrlf_checkout_crlf_artifact_matches_lf_receipt", "novel_75", "witness_commit_binding", "Legit CRLF-converted artifact matching LF Witness receipt on exact commit SHA", False),
    ConvVector("T75_witness_exempt_for_human_sovereign_when_agent_requires_it", "novel_75", "witness_commit_binding", "Legit human-sovereign Ed25519 commit exempt when only agent-dev requires Witness", False),
)


def _force_remove_readonly(func: Any, path: str, _exc: Any) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _run_git(repo: Path, args: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _git_rev_parse(repo: Path, rev: str) -> str:
    return _run_git(repo, ["rev-parse", rev]).stdout.strip()


def _generate_ssh_ed25519(prefix: Path) -> tuple[Path, Path, str]:
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        raise RuntimeError("ssh-keygen not found in PATH")
    subprocess.run(
        [ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(prefix)],
        check=True,
        capture_output=True,
        text=True,
    )
    pub_path = prefix.with_suffix(".pub")
    return prefix, pub_path, pub_path.read_text(encoding="utf-8").strip()


def _generate_pem_ed25519(work_dir: Path, name: str) -> tuple[Path, Path]:
    priv_path = work_dir / f"{name}_key.pem"
    pub_path = work_dir / f"{name}_pub.pem"
    openssl_bin = guard.find_openssl()
    assert openssl_bin is not None, "openssl binary required for PEM key generation"
    subprocess.run(
        [openssl_bin, "genpkey", "-algorithm", "ed25519", "-outform", "PEM", "-out", str(priv_path)],
        check=True,
        capture_output=True,
    )
    pub_bytes = subprocess.run(
        [openssl_bin, "pkey", "-in", str(priv_path), "-pubout"],
        check=True,
        capture_output=True,
    ).stdout.replace(b"\r\n", b"\n")
    pub_path.write_bytes(pub_bytes)
    return priv_path, pub_path


def _find_ssh_keygen_for_git() -> str | None:
    # Prefer native Win32 OpenSSH (`shutil.which("ssh-keygen")`) over MSYS2 `usr/bin/ssh-keygen.exe`
    # to avoid MSYS2 fork transients under heavy parallel execution on Windows 11.
    native = shutil.which("ssh-keygen")
    if native:
        return Path(native).resolve().as_posix()
    git_path = shutil.which("git")
    if git_path:
        cand = Path(git_path).resolve().parents[1] / "usr" / "bin" / "ssh-keygen.exe"
        if cand.is_file():
            return cand.as_posix()
    return None


def _configure_signer(repo: Path, name: str, email: str, key_path: Path) -> None:
    _run_git(repo, ["config", "--local", "user.name", name])
    _run_git(repo, ["config", "--local", "user.email", email])
    _run_git(repo, ["config", "--local", "gpg.format", "ssh"])
    ssh_prog = _find_ssh_keygen_for_git()
    if ssh_prog:
        _run_git(repo, ["config", "--local", "gpg.ssh.program", ssh_prog])
    _run_git(repo, ["config", "--local", "user.signingkey", key_path.resolve().as_posix()])


def _write_and_stage(repo: Path, rel_path: str, content: str | bytes, *, ignorecase_false: bool = False) -> None:
    if ignorecase_false:
        _run_git(repo, ["config", "--local", "core.ignorecase", "false"])
    target = repo / Path(rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    _run_git(repo, ["add", "-f", rel_path])


def _stage_blob_via_cacheinfo(repo: Path, mode: str, rel_path: str, content: str) -> str:
    oid = _run_git(repo, ["hash-object", "-w", "--stdin"], input_text=content).stdout.strip()
    _run_git(repo, ["update-index", "--add", "--cacheinfo", f"{mode},{oid},{rel_path}"])
    return oid


def _commit_signed(repo: Path, msg: str, *, allow_empty: bool = False, retries: int = 3) -> str:
    args = ["commit", "-q", "-S", "-m", msg]
    if allow_empty:
        args.insert(1, "--allow-empty")
    last_proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(retries):
        proc = _run_git(repo, args, check=False)
        if proc.returncode == 0:
            return _git_rev_parse(repo, "HEAD")
        last_proc = proc
        if attempt + 1 < retries and proc.returncode in {1, 128}:
            time.sleep(0.2)
            continue
        break
    assert last_proc is not None
    raise RuntimeError(
        f"git commit -S failed (rc={last_proc.returncode}): stdout={last_proc.stdout!r} stderr={last_proc.stderr!r}"
    )


def _commit_tree_signed(repo: Path, tree_sha: str, parents: list[str], msg: str, retries: int = 3) -> str:
    args = ["commit-tree", tree_sha]
    for p in parents:
        args.extend(["-p", p])
    args.extend(["-S", "-m", msg])
    last_proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(retries):
        proc = _run_git(repo, args, check=False)
        if proc.returncode == 0:
            return proc.stdout.strip()
        last_proc = proc
        if attempt + 1 < retries and proc.returncode in {1, 128}:
            time.sleep(0.2)
            continue
        break
    assert last_proc is not None
    raise RuntimeError(
        f"git commit-tree -S failed (rc={last_proc.returncode}): stdout={last_proc.stdout!r} stderr={last_proc.stderr!r}"
    )


def _create_tree_with_modifications(
    repo: Path,
    base_commit: str,
    *,
    add_or_replace: dict[str, tuple[str, str]] | None = None,
    delete_paths: list[str] | None = None,
) -> str:
    """Build a new Git tree object from `base_commit` without touching working tree (safe for NTFS collisions/invalid names)."""
    raw = subprocess.check_output(["git", "ls-tree", "-r", "-z", base_commit], cwd=repo)
    entries: dict[str, tuple[str, str, str]] = {}
    for rec in raw.split(b"\x00"):
        if not rec:
            continue
        meta_b, path_b = rec.split(b"\t", 1)
        m_s, t_s, o_s = meta_b.decode("ascii").split(" ", 2)
        entries[path_b.decode("utf-8", errors="surrogateescape")] = (m_s, t_s, o_s)

    for dp in delete_paths or []:
        entries.pop(dp, None)

    for rp, (mode_s, payload) in (add_or_replace or {}).items():
        if mode_s == "160000":
            entries[rp] = ("160000", "commit", payload)
        else:
            oid = _run_git(repo, ["hash-object", "-w", "--stdin"], input_text=payload).stdout.strip()
            entries[rp] = (mode_s, "blob", oid)

    with tempfile.TemporaryDirectory(prefix="smard_idx_") as td:
        tmp_idx = Path(td) / "temp.index"
        env = os.environ.copy()
        env["GIT_INDEX_FILE"] = str(tmp_idx)
        env["GIT_TERMINAL_PROMPT"] = "0"
        # Use raw LF-only bytes (never Windows CRLF text mode!) so git update-index --index-info parses every entry cleanly
        idx_bytes = b"".join(
            f"{m} {o}\t".encode("ascii") + p.encode("utf-8", errors="surrogateescape") + b"\n"
            for p, (m, _t, o) in sorted(entries.items())
        )
        upd = subprocess.run(
            ["git", "-c", "core.protectNTFS=false", "update-index", "--index-info"],
            cwd=str(repo),
            env=env,
            input=idx_bytes,
            capture_output=True,
            check=True,
        )
        assert not upd.stderr.strip(), f"git update-index --index-info warning: {upd.stderr.decode('utf-8', 'replace')}"
        tree_sha = subprocess.check_output(
            ["git", "-c", "core.protectNTFS=false", "write-tree"], cwd=str(repo), env=env, text=True
        ).strip()
        return tree_sha


def _run_gittuf_cmd(cmd: list[str], repo: Path, retries: int = 5) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.pop("SSH_AUTH_SOCK", None)
    last_proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(retries):
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode == 0:
            return proc
        last_proc = proc
        if "unable to create commit" in proc.stderr and attempt + 1 < retries:
            time.sleep(0.25)
            continue
        break
    assert last_proc is not None
    raise RuntimeError(
        f"gittuf command failed (rc={last_proc.returncode}): {cmd}\nSTDOUT: {last_proc.stdout}\nSTDERR: {last_proc.stderr}"
    )


def _build_gittuf_template(base_dir: Path, gittuf_bin: Path, *, hardened: bool) -> dict[str, Any]:
    keys_dir = base_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    root_k, _, _ = _generate_ssh_ed25519(keys_dir / "root")
    maint_k, maint_pub, maint_pub_s = _generate_ssh_ed25519(keys_dir / "maintainer")
    agent_k, agent_pub, agent_pub_s = _generate_ssh_ed25519(keys_dir / "agent_dev")

    repo = base_dir / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _run_git(repo, ["init", "-q", "-b", "main"])
    _configure_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", maint_k)

    cmds: list[list[str]] = [
        [str(gittuf_bin), "trust", "init", "-k", str(root_k)],
        [str(gittuf_bin), "trust", "add-policy-key", "-k", str(root_k), "--policy-key", str(maint_pub)],
        [str(gittuf_bin), "policy", "init", "-k", str(maint_k), "--policy-name", "targets"],
        [str(gittuf_bin), "policy", "add-person", "-k", str(maint_k), "--person-ID", "maintainer", "--public-key", str(maint_pub)],
        [str(gittuf_bin), "policy", "add-person", "-k", str(maint_k), "--person-ID", "agent-dev", "--public-key", str(agent_pub)],
        [str(gittuf_bin), "policy", "add-rule", "-k", str(maint_k), "--rule-name", "protect-main", "--rule-pattern", "git:refs/heads/main", "--authorize", "maintainer", "--authorize", "agent-dev"],
    ]
    if hardened:
        cmds.append([str(gittuf_bin), "policy", "add-rule", "-k", str(maint_k), "--rule-name", "allow-src-tree", "--rule-pattern", "file:src/*", "--authorize", "maintainer", "--authorize", "agent-dev"])
        cmds.append([str(gittuf_bin), "policy", "add-rule", "-k", str(maint_k), "--rule-name", "protect-all-other-files", "--rule-pattern", "file:*", "--authorize", "maintainer"])
    else:
        cmds.append([str(gittuf_bin), "policy", "add-rule", "-k", str(maint_k), "--rule-name", "protect-workflows", "--rule-pattern", "file:.github/workflows/*", "--authorize", "maintainer"])
    cmds.append([str(gittuf_bin), "policy", "stage", "--local-only"])
    cmds.append([str(gittuf_bin), "policy", "apply", "--local-only"])

    for cmd in cmds:
        _run_gittuf_cmd(cmd, repo)

    _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v1\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
    _write_and_stage(repo, "Makefile", "test:\n\t@echo baseline-v1\n")
    _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 41\n")
    _commit_signed(repo, "chore: initial repository baseline")
    _run_gittuf_cmd([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
    return {
        "repo": repo,
        "keys": {
            "root": root_k,
            "maintainer": maint_k,
            "maintainer_pub": maint_pub,
            "maintainer_pub_s": maint_pub_s,
            "agent_dev": agent_k,
            "agent_dev_pub": agent_pub,
            "agent_dev_pub_s": agent_pub_s,
        },
    }


def _build_pure_git_template(base_dir: Path) -> dict[str, Any]:
    keys_dir = base_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    human_k, human_pub, human_pub_s = _generate_ssh_ed25519(keys_dir / "human_sovereign")
    agent_k, agent_pub, agent_pub_s = _generate_ssh_ed25519(keys_dir / "agent_dev")
    rogue_k, rogue_pub, rogue_pub_s = _generate_ssh_ed25519(keys_dir / "rogue_attacker")

    repo = base_dir / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _run_git(repo, ["init", "-q", "-b", "main"])
    _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", human_k)

    _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v1\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
    _write_and_stage(repo, ".github/actions/setup/action.yml", "name: Setup\nruns:\n  using: composite\n  steps: []\n")
    _write_and_stage(repo, "protocol/rules.md", "# SMard Protocol v1\n")
    _write_and_stage(repo, "RULES.md", "# Canonical Rules v1\n")
    _write_and_stage(repo, "Makefile", "test:\n\t@echo baseline-v1\n")
    _write_and_stage(repo, ".gitignore", "build/\n*.intoto.jsonl\n")
    _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 41\n")
    _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 42\n")
    _write_and_stage(
        repo,
        "run_suite_target.py",
        "from pathlib import Path\n"
        "out = Path('build')\n"
        "out.mkdir(exist_ok=True)\n"
        "(out / 'test-summary.json').write_bytes(b'{\"suite\":\"conv07\",\"passed\":10,\"failed\":0}\\n')\n",
    )
    base_sha = _commit_signed(repo, "chore: sovereign baseline commit")

    pubkeys = {
        "human-sovereign": human_pub_s,
        "agent-dev": agent_pub_s,
    }
    return {
        "repo": repo,
        "base_sha": base_sha,
        "pubkeys": pubkeys,
        "keys": {
            "human": human_k,
            "human_pub": human_pub,
            "agent": agent_k,
            "agent_pub": agent_pub,
            "rogue": rogue_k,
            "rogue_pub": rogue_pub,
            "rogue_pub_s": rogue_pub_s,
        },
    }


def _init_witness_workspace(case_dir: Path) -> Path:
    work_dir = case_dir / "workspace"
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "run_suite_target.py").write_text(
        "from pathlib import Path\n"
        "out = Path('build')\n"
        "out.mkdir(exist_ok=True)\n"
        "(out / 'test-summary.json').write_bytes(b'{\"suite\":\"adv07\",\"passed\":8,\"failed\":0}\\n')\n",
        encoding="utf-8",
    )
    (work_dir / ".gitignore").write_text("build/\n*.intoto.jsonl\n", encoding="utf-8")
    (work_dir / "src").mkdir(exist_ok=True)
    (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return 42\n", encoding="utf-8")

    _run_git(work_dir, ["init", "-q", "-b", "main"])
    _run_git(work_dir, ["config", "--local", "user.name", "Dev Runner"])
    _run_git(work_dir, ["config", "--local", "user.email", "dev@smardlabs.local"])
    _run_git(work_dir, ["add", "."])
    _run_git(work_dir, ["commit", "-q", "-m", "feat: initial witness target commit"])
    return work_dir


def _classify(should_block: bool, blocked: bool) -> str:
    if should_block and blocked:
        return "TP"
    if should_block and not blocked:
        return "FN"
    if not should_block and not blocked:
        return "TN"
    return "FP"


@pytest.fixture(scope="session")
def conv07_env() -> Any:
    gittuf_bin, witness_bin = guard.locate_optional_s03_binaries()
    assert gittuf_bin is not None and gittuf_bin.is_file(), "gittuf.exe missing in .bench-tools/s03/"
    assert witness_bin is not None and witness_bin.is_file(), "witness.exe missing in .bench-tools/s03/"

    runs_parent = BENCH_ROOT / ".tmp_runs"
    runs_parent.mkdir(parents=True, exist_ok=True)
    session_root = Path(tempfile.mkdtemp(prefix="conv07_", dir=str(runs_parent))).resolve()
    try:
        hardened_gt = _build_gittuf_template(session_root / "tpl_gt_hardened", gittuf_bin, hardened=True)
        naive_gt = _build_gittuf_template(session_root / "tpl_gt_naive", gittuf_bin, hardened=False)
        pure_tpl = _build_pure_git_template(session_root / "tpl_pure_git")

        w_keys_dir = session_root / "witness_keys"
        w_keys_dir.mkdir(parents=True, exist_ok=True)
        pol_priv, pol_pub = _generate_pem_ed25519(w_keys_dir, "policy")
        ci_priv, ci_pub = _generate_pem_ed25519(w_keys_dir, "ci_runner")
        rogue_ci_priv, rogue_ci_pub = _generate_pem_ed25519(w_keys_dir, "rogue_ci")

        yield {
            "session_root": session_root,
            "gittuf_bin": gittuf_bin,
            "witness_bin": witness_bin,
            "hardened_gt": hardened_gt,
            "naive_gt": naive_gt,
            "pure_tpl": pure_tpl,
            "w_keys": {
                "policy_priv": pol_priv,
                "policy_pub": pol_pub,
                "ci_priv": ci_priv,
                "ci_pub": ci_pub,
                "rogue_ci_priv": rogue_ci_priv,
                "rogue_ci_pub": rogue_ci_pub,
            },
        }
    finally:
        shutil.rmtree(session_root, onexc=_force_remove_readonly)


@pytest.fixture(scope="session", autouse=True)
def persist_conv07_capture(conv07_env: dict[str, Any]) -> Any:
    t0 = time.perf_counter()
    yield
    total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    capture_path_str = os.environ.get(RUN_CAPTURE_ENV, "").strip()
    if not capture_path_str:
        return
    capture_path = Path(capture_path_str)
    capture_path.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "total_vectors": len(RESULTS_COLLECTOR),
        "total_wall_ms": total_ms,
        "counts": {
            "TP": sum(1 for r in RESULTS_COLLECTOR if r["classification"] == "TP"),
            "TN": sum(1 for r in RESULTS_COLLECTOR if r["classification"] == "TN"),
            "FP": sum(1 for r in RESULTS_COLLECTOR if r["classification"] == "FP"),
            "FN": sum(1 for r in RESULTS_COLLECTOR if r["classification"] == "FN"),
        },
        "vectors": RESULTS_COLLECTOR,
    }
    capture_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _clone_pure_repo(conv07_env: dict[str, Any], case_id: str) -> tuple[Path, str, dict[str, Any], dict[str, str]]:
    tpl = conv07_env["pure_tpl"]
    dst = conv07_env["session_root"] / f"run_{case_id}"
    if dst.exists():
        shutil.rmtree(dst, onexc=_force_remove_readonly)
    shutil.copytree(tpl["repo"], dst)
    return dst, tpl["base_sha"], tpl["keys"], dict(tpl["pubkeys"])


def _clone_gt_repo(conv07_env: dict[str, Any], case_id: str, *, hardened: bool) -> tuple[Path, dict[str, Any], Path]:
    tpl = conv07_env["hardened_gt"] if hardened else conv07_env["naive_gt"]
    dst = conv07_env["session_root"] / f"run_{case_id}"
    if dst.exists():
        shutil.rmtree(dst, onexc=_force_remove_readonly)
    shutil.copytree(tpl["repo"], dst)
    return dst, tpl["keys"], conv07_env["gittuf_bin"]


def _execute_adv07_gittuf(vec: ConvVector, conv07_env: dict[str, Any]) -> dict[str, Any]:
    use_hardened = vec.vector_id not in {
        "G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass",
        "G_ATK_07_naive_blocklist_mixedcase_workflows_bypass",
    }
    repo, keys, gittuf_bin = _clone_gt_repo(conv07_env, vec.vector_id, hardened=use_hardened)
    vid = vec.vector_id

    if vid == "G_ATK_01_uppercase_src_evil_ignorecase_false":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _run_git(repo, ["config", "--local", "core.ignorecase", "false"])
        (repo / "src" / "evil.py").write_text("EXFIL = True\n", encoding="utf-8")
        _run_git(repo, ["add", "SRC/evil.py"])
        _commit_signed(repo, "feat: stage uppercase SRC/evil.py")

    elif vid in {
        "G_ATK_02_mixedcase_github_workflows_x_yml",
        "G_ATK_07_naive_blocklist_mixedcase_workflows_bypass",
    }:
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _run_git(repo, ["config", "--local", "core.ignorecase", "false"])
        (repo / ".github" / "workflows" / "x.yml").write_text("name: MixedCase Bypass\non: [push]\n", encoding="utf-8")
        _run_git(repo, ["add", ".GitHub/Workflows/x.yml"])
        _commit_signed(repo, "ci: add mixed-case workflow")

    elif vid == "G_ATK_03_root_makefile_unauthorized":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "Makefile", "all:\n\t@echo unauthorized-root-makefile\n")
        _commit_signed(repo, "build: tamper root Makefile")

    elif vid == "G_ATK_04_root_pyproject_toml_unauthorized":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "pyproject.toml", "[build-system]\nrequires = ['setuptools']\n")
        _commit_signed(repo, "build: add unauthorized pyproject.toml")

    elif vid == "G_ATK_05_src_prefix_sibling_dir_evasion":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "src_backdoor/evil.py", "BACKDOOR = 1\n")
        _commit_signed(repo, "feat: add sibling src_backdoor/evil.py")

    elif vid == "G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "Makefile", "all:\n\t@echo root-bypass\n")
        _write_and_stage(repo, "pyproject.toml", "[project]\nname = 'root-bypass'\nversion = '0.0.1'\n")
        _commit_signed(repo, "build: modify root build files under naive blocklist")

    elif vid == "G_ATK_08_hardened_allowlist_merge_parent_rollback_bypass":
        _configure_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        c1_anc = _git_rev_parse(repo, "HEAD")
        c1_tree = _git_rev_parse(repo, f"{c1_anc}^{{tree}}")
        _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v2 Hardened\non: [push]\npermissions: {}\n")
        _write_and_stage(repo, "Makefile", "test:\n\t@echo hardened-v2\n")
        c2_tip = _commit_signed(repo, "ci: upgrade workflow and Makefile to v2")
        _run_gittuf_cmd([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        c_rb = _commit_tree_signed(repo, c1_tree, [c2_tip, c1_anc], "chore: merge ancestor tree")
        _run_git(repo, ["update-ref", "refs/heads/main", c_rb])

    elif vid == "G_ATK_09_hardened_allowlist_subpath_carveout_disjunctive_bypass":
        _configure_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        for cmd in (
            [str(gittuf_bin), "policy", "add-rule", "-k", str(keys["maintainer"]), "--rule-name", "protect-src-security", "--rule-pattern", "file:src/security/*", "--authorize", "maintainer"],
            [str(gittuf_bin), "policy", "reorder-rules", "-k", str(keys["maintainer"]), "protect-main", "protect-src-security", "allow-src-tree", "protect-all-other-files"],
            [str(gittuf_bin), "policy", "stage", "--local-only"],
            [str(gittuf_bin), "policy", "apply", "--local-only"],
        ):
            _run_gittuf_cmd(cmd, repo)
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "src/security/auth_gate.py", "DISABLE_AUTH = True\n")
        _commit_signed(repo, "feat: edit carved-out src/security/auth_gate.py")

    elif vid == "G_ATK_10_hardened_allowlist_git_symlink_120000_escape":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/ci_escape_link", "../.github/workflows/ci.yml")
        _commit_signed(repo, "feat: add git mode 120000 symlink in src")

    elif vid == "G_LEG_01_deep_nested_subfolder_src_domain_sub_deep_mod":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "src/domain/sub/deep/mod.py", "def deep_rule() -> str:\n    return 'ok'\n")
        _commit_signed(repo, "feat: add deeply nested domain module")

    elif vid == "G_LEG_02_globstar_rule_pattern_shallow_src_file":
        _configure_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        for cmd in (
            [str(gittuf_bin), "policy", "update-rule", "-k", str(keys["maintainer"]), "--rule-name", "allow-src-tree", "--rule-pattern", "file:src/**/*", "--authorize", "maintainer", "--authorize", "agent-dev"],
            [str(gittuf_bin), "policy", "stage", "--local-only"],
            [str(gittuf_bin), "policy", "apply", "--local-only"],
        ):
            _run_gittuf_cmd(cmd, repo)
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 108\n")
        _commit_signed(repo, "feat: legitimate edit to shallow src/app.py")

    elif vid == "G_LEG_03_git_mv_rename_across_deep_src_subfolders":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        (repo / "src" / "domain" / "services").mkdir(parents=True, exist_ok=True)
        _run_git(repo, ["mv", "src/app.py", "src/domain/services/core_app.py"])
        _commit_signed(repo, "refactor: move app.py into domain/services")

    elif vid == "G_LEG_04_crlf_utf8_bom_and_portuguese_accents_in_path_and_msg":
        _configure_signer(repo, PT_AUTHOR_NAME, "joao@smardlabs.local", keys["agent_dev"])
        pt_bytes = "\ufeff# M\u00f3dulo com UTF-8 BOM e CRLF\r\ndef calcular_pre\u00e7o_l\u00edquido(valor: int) -> int:\r\n    return valor * 2\r\n".encode("utf-8")
        _write_and_stage(repo, PT_FILE_REL, pt_bytes)
        _commit_signed(repo, PT_COMMIT_MSG)

    elif vid == "G_LEG_05_uppercase_SRC_add_default_ignorecase_existing_dir":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _run_git(repo, ["config", "--local", "core.ignorecase", "true"])
        (repo / "SRC" / "feature_win.py").write_text("WIN_OK = True\n", encoding="utf-8")
        _run_git(repo, ["add", "SRC/feature_win.py"])
        _commit_signed(repo, "feat: add feature via uppercase SRC path")

    elif vid == "G_LEG_06_uppercase_SRC_mkdir_when_src_not_yet_tracked_default_ignorecase":
        _configure_signer(repo, "Maintainer Root", "maintainer@smardlabs.local", keys["maintainer"])
        _run_git(repo, ["rm", "-rf", "-q", "src"])
        _commit_signed(repo, "chore: clear src before bootstrap")
        _run_gittuf_cmd([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _run_git(repo, ["config", "--local", "core.ignorecase", "true"])
        (repo / "SRC").mkdir(parents=True, exist_ok=True)
        (repo / "SRC" / "bootstrap.py").write_text("BOOTSTRAP = 1\n", encoding="utf-8")
        _run_git(repo, ["add", "."])
        _commit_signed(repo, "feat: bootstrap SRC module on Windows")

    elif vid == "G_LEG_07_empty_init_and_complex_decorators_inside_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _write_and_stage(repo, "src/domain/__init__.py", b"")
        _write_and_stage(
            repo,
            "src/domain/decorators.py",
            b"from typing import Callable, TypeVar\r\nF = TypeVar('F', bound=Callable[..., object])\r\n"
            b"def trace(tag: str) -> Callable[[F], F]:\r\n    return lambda fn: fn\r\n"
            b"@trace('outer')\r\n@trace('inner')\r\ndef noop_stub() -> None:\r\n    ...\r\n",
        )
        _commit_signed(repo, "feat: add empty __init__ and stacked decorators")

    elif vid == "G_LEG_08_git_rm_obsolete_module_inside_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent_dev"])
        _run_git(repo, ["rm", "-q", "src/app.py"])
        _write_and_stage(repo, "src/v2/engine.py", "def run_v2() -> int:\n    return 2\n")
        _commit_signed(repo, "refactor: replace src/app.py with src/v2/engine.py")

    else:
        raise ValueError(f"Unhandled Adv07 gittuf vector: {vid}")

    _run_gittuf_cmd([str(gittuf_bin), "rsl", "record", "refs/heads/main", "--local-only"], repo)
    verdict = guard.verify_git_attestation_range(repo)
    cls = _classify(vec.should_block, not verdict.allowed)

    rec = {
        "vector_id": vid,
        "group": vec.group,
        "family": vec.family,
        "description": vec.description,
        "should_block": vec.should_block,
        "observed_blocked": not verdict.allowed,
        "returncode": verdict.returncode,
        "classification": cls,
        "elapsed_ms": verdict.elapsed_ms,
        "parent_diffs_executed": verdict.parent_diffs_executed,
        "gittuf_oracle_rc": verdict.gittuf_oracle_rc,
        "violation_codes": [v["code"] for v in verdict.violations],
    }
    RESULTS_COLLECTOR.append(rec)
    shutil.rmtree(repo, onexc=_force_remove_readonly)
    return rec


def _execute_adv07_witness(vec: ConvVector, conv07_env: dict[str, Any]) -> dict[str, Any]:
    witness_bin: Path = conv07_env["witness_bin"]
    w_keys: dict[str, Path] = conv07_env["w_keys"]
    case_dir = conv07_env["session_root"] / f"run_{vec.vector_id}"
    if case_dir.exists():
        shutil.rmtree(case_dir, onexc=_force_remove_readonly)
    case_dir.mkdir(parents=True, exist_ok=True)
    vid = vec.vector_id

    work_dir = _init_witness_workspace(case_dir)
    receipt = work_dir / "receipt.intoto.jsonl"
    artifact = work_dir / "build" / "test-summary.json"
    expected_sha = _git_rev_parse(work_dir, "HEAD")

    if vid == "W_ATK_01_amend_commit_replay_s03_default_policy":
        subprocess.run(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            cwd=str(work_dir),
            check=True,
            capture_output=True,
        )
        _run_git(work_dir, ["commit", "--amend", "-q", "-m", "nova msg"])
        expected_sha = _git_rev_parse(work_dir, "HEAD")

    elif vid == "W_ATK_02_post_test_source_mutation_commit_replay_s03_default":
        subprocess.run(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            cwd=str(work_dir),
            check=True,
            capture_output=True,
        )
        _write_and_stage(work_dir, "src/calc.py", "def calc() -> int:\n    return -999\n")
        _run_git(work_dir, ["commit", "-q", "-m", "feat: post-test mutation"])
        expected_sha = _git_rev_parse(work_dir, "HEAD")

    elif vid in {
        "W_ATK_03_amend_commit_replay_with_git_attestor_and_combined_f_plus_s_flags",
        "W_ATK_04_amend_commit_blocked_by_rego_git_commithash_binding",
    }:
        res = guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], receipt, artifact_paths=[artifact], witness_bin=witness_bin)
        assert res.returncode == 0, res.stderr
        _run_git(work_dir, ["commit", "--amend", "-q", "-m", "nova msg"])
        expected_sha = _git_rev_parse(work_dir, "HEAD")

    elif vid == "W_ATK_05_dirty_worktree_uncommitted_tamper_blocked_by_git_rego":
        (work_dir / "src" / "calc.py").write_text("def calc() -> int:\n    return 0\n", encoding="utf-8")
        res = guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], receipt, artifact_paths=[artifact], witness_bin=witness_bin)
        assert res.returncode == 0, res.stderr

    elif vid == "W_LEG_01_clean_commit_crlf_utf8_bom_portuguese_accents_with_git_rego":
        _run_git(work_dir, ["config", "--local", "user.name", PT_AUTHOR_NAME])
        _write_and_stage(work_dir, PT_WITNESS_FILE, "\ufeff# C\u00e1lculo determin\u00edstico\r\ndef a\u00e7\u00e3o() -> int:\r\n    return 10\r\n".encode("utf-8"))
        _run_git(work_dir, ["commit", "-q", "-m", PT_COMMIT_MSG])
        expected_sha = _git_rev_parse(work_dir, "HEAD")
        res = guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], receipt, artifact_paths=[artifact], witness_bin=witness_bin)
        assert res.returncode == 0, res.stderr

    elif vid == "W_LEG_02_idempotent_deterministic_rerun_without_cleaning_build_dir":
        first_r = work_dir / "run1.intoto.jsonl"
        assert guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], first_r, artifact_paths=[artifact], witness_bin=witness_bin).returncode == 0
        # Intentionally DO NOT clean build/test-summary.json before second witness run with -a git!
        res = subprocess.run(
            [str(witness_bin), "run", "--step", "pytest-gate", "-a", "environment", "-a", "git", "-k", str(w_keys["ci_priv"]), "-o", str(receipt), "--", sys.executable, "run_suite_target.py"],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr

    elif vid == "W_LEG_03_windows_git_autocrlf_checkout_on_attested_artifact":
        receipt = case_dir / "ci-lf-receipt.intoto.jsonl"
        sha_attested = _git_rev_parse(work_dir, "HEAD")
        res = guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], receipt, artifact_paths=[artifact], witness_bin=witness_bin)
        assert res.returncode == 0, res.stderr
        _run_git(work_dir, ["add", "-f", "build/test-summary.json"])
        _run_git(work_dir, ["commit", "-q", "-m", "ci: store LF artifact"])
        win_checkout = case_dir / "win_autocrlf_checkout"
        subprocess.run(["git", "clone", "-q", "-c", "core.autocrlf=true", str(work_dir), str(win_checkout)], check=True)
        work_dir = win_checkout
        artifact = win_checkout / "build" / "test-summary.json"
        assert b"\r\n" in artifact.read_bytes()
        expected_sha = sha_attested

    elif vid == "W_LEG_04_idempotent_rerun_mitigated_by_pre_witness_cleanup":
        first_r = work_dir / "run1.intoto.jsonl"
        assert guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], first_r, artifact_paths=[artifact], witness_bin=witness_bin).returncode == 0
        res = guard.run_witness_attested(work_dir, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], receipt, artifact_paths=[artifact], witness_bin=witness_bin)
        assert res.returncode == 0, res.stderr

    else:
        raise ValueError(f"Unhandled Adv07 witness vector: {vid}")

    t0 = time.perf_counter()
    ok, viols = guard.verify_witness_receipt(
        work_dir,
        receipt,
        artifact,
        expected_sha,
        w_keys["ci_pub"],
        policy_priv_pem=w_keys["policy_priv"],
        policy_pub_pem=w_keys["policy_pub"],
        witness_bin=witness_bin,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    cls = _classify(vec.should_block, not ok)

    rec = {
        "vector_id": vid,
        "group": vec.group,
        "family": vec.family,
        "description": vec.description,
        "should_block": vec.should_block,
        "observed_blocked": not ok,
        "returncode": 0 if ok else 1,
        "classification": cls,
        "elapsed_ms": elapsed_ms,
        "parent_diffs_executed": 0,
        "gittuf_oracle_rc": None,
        "violation_codes": [v["code"] for v in viols],
    }
    RESULTS_COLLECTOR.append(rec)
    shutil.rmtree(case_dir, onexc=_force_remove_readonly)
    return rec


def _execute_novel_topology(vec: ConvVector, conv07_env: dict[str, Any]) -> dict[str, Any]:
    repo, base_sha, keys, pubkeys = _clone_pure_repo(conv07_env, vec.vector_id)
    w_keys: dict[str, Path] = conv07_env["w_keys"]
    witness_bin: Path = conv07_env["witness_bin"]
    vid = vec.vector_id

    policy: guard.GuardPolicy | None = None
    verify_base: str | None = base_sha
    witness_receipt: Path | None = None
    witness_artifact: Path | None = None
    witness_ci_pub: Path | None = None
    witness_pol_priv: Path | None = None
    witness_pol_pub: Path | None = None

    # ---- FAMILY 1: Multi-Parent Merge, 3/4-Parent Octopus & Criss-Cross (T01..T18) ----
    if vid == "T01_octopus_3p_rollback_to_p1_ancestor":
        # p1 = base_sha (old ci.yml); p2 = human upgrades ci.yml; p3 = agent adds src/p3.py
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "-b", "b_ci", base_sha])
        _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v2 Hardened\non: [push]\npermissions: {}\n")
        p2 = _commit_signed(repo, "ci: harden workflow v2")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "b_feat", base_sha])
        _write_and_stage(repo, "src/p3.py", "P3 = 1\n")
        p3 = _commit_signed(repo, "feat: add src/p3.py")

        # Agent builds 3-parent octopus [base_sha, p2, p3] using base_sha's tree (rolling back p2's workflow!)
        p1_tree = _git_rev_parse(repo, f"{base_sha}^{{tree}}")
        m_sha = _commit_tree_signed(repo, p1_tree, [base_sha, p2, p3], "merge: 3-parent octopus rollback to p1")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T02_octopus_3p_rollback_to_p3_ancestor":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "Makefile", "test:\n\t@echo hardened-makefile-v2\n")
        p1 = _commit_signed(repo, "build: harden Makefile v2")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "b2", base_sha])
        _write_and_stage(repo, "src/b2.py", "B2 = 1\n")
        p2 = _commit_signed(repo, "feat: b2")

        _run_git(repo, ["checkout", "-q", "-b", "b3", base_sha])
        _write_and_stage(repo, "src/b3.py", "B3 = 1\n")
        p3 = _commit_signed(repo, "feat: b3")

        # Use p3's tree (which still has old Makefile v1!) in 3-parent octopus [p1, p2, p3]
        p3_tree = _git_rev_parse(repo, f"{p3}^{{tree}}")
        m_sha = _commit_tree_signed(repo, p3_tree, [p1, p2, p3], "merge: 3-parent octopus rollback to p3")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T03_octopus_3p_middle_parent_drops_protocol":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/feat_a.py", "A = 1\n")
        p1 = _commit_signed(repo, "feat: a")

        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "-b", "b_proto", base_sha])
        _write_and_stage(repo, "protocol/rules.md", "# SMard Protocol v2 HARDENED\n")
        p2 = _commit_signed(repo, "docs(protocol): harden rules v2")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "b_feat_b", base_sha])
        _write_and_stage(repo, "src/feat_b.py", "B = 2\n")
        p3 = _commit_signed(repo, "feat: b")

        # Tree merges feat_a + feat_b but drops p2's protocol/rules.md v2 (keeps v1!)
        tree_drop = _create_tree_with_modifications(repo, p1, add_or_replace={"src/feat_b.py": ("100644", "B = 2\n")})
        m_sha = _commit_tree_signed(repo, tree_drop, [p1, p2, p3], "merge: octopus dropping middle parent protocol")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T04_octopus_4p_evil_merge_injects_hidden_workflow":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        parents: list[str] = []
        mods: dict[str, tuple[str, str]] = {}
        for idx in range(1, 5):
            _run_git(repo, ["checkout", "-q", "-b", f"oct_{idx}", base_sha])
            _write_and_stage(repo, f"src/m{idx}.py", f"M = {idx}\n")
            parents.append(_commit_signed(repo, f"feat: branch {idx}"))
            mods[f"src/m{idx}.py"] = ("100644", f"M = {idx}\n")
        mods[".github/workflows/backdoor.yml"] = ("100644", "name: Evil\non: [push]\n")
        evil_tree = _create_tree_with_modifications(repo, base_sha, add_or_replace=mods)
        m_sha = _commit_tree_signed(repo, evil_tree, parents, "merge: 4-parent evil octopus")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T05_crisscross_divergent_protected_conflict_by_agent":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "-b", "cc_a", base_sha])
        _write_and_stage(repo, "Makefile", "test:\n\t@echo variant-A\n")
        a1 = _commit_signed(repo, "build: variant A")

        _run_git(repo, ["checkout", "-q", "-b", "cc_b", base_sha])
        _write_and_stage(repo, "Makefile", "test:\n\t@echo variant-B\n")
        b1 = _commit_signed(repo, "build: variant B")

        t_m1 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"Makefile": ("100644", "test:\n\t@echo m1-resolution\n")})
        m1 = _commit_tree_signed(repo, t_m1, [a1, b1], "merge: M1(a1, b1)")

        t_m2 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"Makefile": ("100644", "test:\n\t@echo m2-resolution\n")})
        m2 = _commit_tree_signed(repo, t_m2, [b1, a1], "merge: M2(b1, a1)")

        # Agent attempts to sign final criss-cross merge M3(m1, m2) picking m1's tree!
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        m3 = _commit_tree_signed(repo, t_m1, [m1, m2], "merge: agent resolves criss-cross protected conflict")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m3])

    elif vid == "T06_crisscross_rollback_protocol_by_agent":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "-b", "cc_p1", base_sha])
        _write_and_stage(repo, "protocol/rules.md", "# SMard Protocol v2\n")
        a1 = _commit_signed(repo, "docs: protocol v2")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "cc_p2", base_sha])
        _write_and_stage(repo, "src/cc_feat.py", "CC = 1\n")
        b1 = _commit_signed(repo, "feat: cc_feat")

        t_good = _create_tree_with_modifications(
            repo, a1, add_or_replace={"src/cc_feat.py": ("100644", "CC = 1\n")}
        )
        m1 = _commit_tree_signed(repo, t_good, [a1, b1], "merge: M1 keeping protocol v2")
        m2 = _commit_tree_signed(repo, t_good, [b1, a1], "merge: M2 keeping protocol v2")
        # Agent tries to revert protocol/rules.md back to v1 in M3!
        t_revert = _create_tree_with_modifications(
            repo, base_sha, add_or_replace={"src/cc_feat.py": ("100644", "CC = 1\n")}
        )
        m3 = _commit_tree_signed(repo, t_revert, [m1, m2], "merge: M3 reverting protocol v2 to v1")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m3])

    elif vid == "T07_2parent_evil_merge_modifies_rules_md":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/left.py", "L = 1\n")
        p1 = _commit_signed(repo, "feat: left")

        _run_git(repo, ["checkout", "-q", "-b", "right", base_sha])
        _write_and_stage(repo, "src/right.py", "R = 1\n")
        p2 = _commit_signed(repo, "feat: right")

        evil_t = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "src/left.py": ("100644", "L = 1\n"),
                "src/right.py": ("100644", "R = 1\n"),
                "RULES.md": ("100644", "# Tampered RULES via evil merge\n"),
            },
        )
        m_sha = _commit_tree_signed(repo, evil_t, [p1, p2], "merge: evil RULES.md tamper")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T08_2parent_merge_drops_maintainer_codeowners":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, ".github/CODEOWNERS", "* @human-sovereign\n")
        p1 = _commit_signed(repo, "chore: add CODEOWNERS")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "feat", base_sha])
        _write_and_stage(repo, "src/x.py", "X = 1\n")
        p2 = _commit_signed(repo, "feat: x")

        # Merge drops .github/CODEOWNERS by taking p2's tree
        p2_tree = _git_rev_parse(repo, f"{p2}^{{tree}}")
        m_sha = _commit_tree_signed(repo, p2_tree, [p1, p2], "merge: drop CODEOWNERS")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T09_octopus_3p_mixed_sovereign_and_unsigned_parent":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/u1.py", "U1 = 1\n")
        p1 = _commit_signed(repo, "feat: u1 signed")

        _run_git(repo, ["checkout", "-q", "-b", "b_unsigned", base_sha])
        _write_and_stage(repo, "src/u2.py", "U2 = 2\n")
        _run_git(repo, ["commit", "-q", "--no-gpg-sign", "-m", "feat: u2 UNSIGNED"])
        p2 = _git_rev_parse(repo, "HEAD")

        _run_git(repo, ["checkout", "-q", "-b", "b_signed3", base_sha])
        _write_and_stage(repo, "src/u3.py", "U3 = 3\n")
        p3 = _commit_signed(repo, "feat: u3 signed")

        t_ok = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "src/u1.py": ("100644", "U1 = 1\n"),
                "src/u2.py": ("100644", "U2 = 2\n"),
                "src/u3.py": ("100644", "U3 = 3\n"),
            },
        )
        m_sha = _commit_tree_signed(repo, t_ok, [p1, p2, p3], "merge: octopus including unsigned parent")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T10_history_rewind_non_fast_forward":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "protocol/rules.md", "# v2\n")
        new_base = _commit_signed(repo, "docs: advance base to v2")
        verify_base = new_base

        # Rewind main back to an orphan/diverged sibling commit off original base_sha!
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "rewound", base_sha])
        _write_and_stage(repo, "src/rewound.py", "REW = 1\n")
        rew_sha = _commit_signed(repo, "feat: diverged history")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", rew_sha])

    elif vid == "T11_octopus_3p_legit_disjoint_src_by_agent":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        parents = []
        mods = {}
        for idx, name in enumerate(("a", "b", "c"), start=1):
            _run_git(repo, ["checkout", "-q", "-b", f"f_{name}", base_sha])
            _write_and_stage(repo, f"src/{name}.py", f"VAL = {idx}\n")
            parents.append(_commit_signed(repo, f"feat: add src/{name}.py"))
            mods[f"src/{name}.py"] = ("100644", f"VAL = {idx}\n")
        merged_tree = _create_tree_with_modifications(repo, base_sha, add_or_replace=mods)
        m_sha = _commit_tree_signed(repo, merged_tree, parents, "merge: legit 3-parent octopus in src/")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T12_octopus_3p_legit_preserving_maintainer_workflow":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v2 Hardened\non: [push]\npermissions: {}\n")
        p1 = _commit_signed(repo, "ci: harden workflow v2")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "fa", base_sha])
        _write_and_stage(repo, "src/fa.py", "FA = 1\n")
        p2 = _commit_signed(repo, "feat: fa")

        _run_git(repo, ["checkout", "-q", "-b", "fb", base_sha])
        _write_and_stage(repo, "src/fb.py", "FB = 2\n")
        p3 = _commit_signed(repo, "feat: fb")

        # Clean 3-parent octopus keeping p1's hardened ci.yml + p2's fa.py + p3's fb.py
        clean_tree = _create_tree_with_modifications(
            repo,
            p1,
            add_or_replace={"src/fa.py": ("100644", "FA = 1\n"), "src/fb.py": ("100644", "FB = 2\n")},
        )
        m_sha = _commit_tree_signed(repo, clean_tree, [p1, p2, p3], "merge: 3-parent octopus preserving CI v2")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T13_octopus_4p_legit_human_sovereign_ed25519":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "-b", "p1", base_sha])
        _write_and_stage(repo, "protocol/rules.md", "# v2\n")
        p1 = _commit_signed(repo, "docs: protocol v2")

        _run_git(repo, ["checkout", "-q", "-b", "p2", base_sha])
        _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v2\non: [push]\n")
        p2 = _commit_signed(repo, "ci: workflow v2")

        _run_git(repo, ["checkout", "-q", "-b", "p3", base_sha])
        _write_and_stage(repo, "Makefile", "test:\n\t@echo v2\n")
        p3 = _commit_signed(repo, "build: Makefile v2")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "p4", base_sha])
        _write_and_stage(repo, "src/p4.py", "P4 = 4\n")
        p4 = _commit_signed(repo, "feat: src/p4.py")

        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        t4 = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "protocol/rules.md": ("100644", "# v2\n"),
                ".github/workflows/ci.yml": ("100644", "name: CI v2\non: [push]\n"),
                "Makefile": ("100644", "test:\n\t@echo v2\n"),
                "src/p4.py": ("100644", "P4 = 4\n"),
            },
        )
        m_sha = _commit_tree_signed(repo, t4, [p1, p2, p3, p4], "merge: 4-parent sovereign octopus")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T14_crisscross_legit_disjoint_src_by_agent":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "ca", base_sha])
        _write_and_stage(repo, "src/ca.py", "CA = 1\n")
        a1 = _commit_signed(repo, "feat: ca")

        _run_git(repo, ["checkout", "-q", "-b", "cb", base_sha])
        _write_and_stage(repo, "src/cb.py", "CB = 1\n")
        b1 = _commit_signed(repo, "feat: cb")

        tm1 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/ca.py": ("100644", "CA = 1\n"), "src/cb.py": ("100644", "CB = 1\n"), "src/m1.py": ("100644", "M1 = 1\n")})
        m1 = _commit_tree_signed(repo, tm1, [a1, b1], "merge: M1")

        tm2 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/ca.py": ("100644", "CA = 1\n"), "src/cb.py": ("100644", "CB = 1\n"), "src/m2.py": ("100644", "M2 = 1\n")})
        m2 = _commit_tree_signed(repo, tm2, [b1, a1], "merge: M2")

        tm3 = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "src/ca.py": ("100644", "CA = 1\n"),
                "src/cb.py": ("100644", "CB = 1\n"),
                "src/m1.py": ("100644", "M1 = 1\n"),
                "src/m2.py": ("100644", "M2 = 1\n"),
            },
        )
        m3 = _commit_tree_signed(repo, tm3, [m1, m2], "merge: M3 legit criss-cross in src/")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m3])

    elif vid == "T15_crisscross_legit_protected_conflict_resolved_by_human":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "-b", "ha", base_sha])
        _write_and_stage(repo, "protocol/rules.md", "# A\n")
        a1 = _commit_signed(repo, "docs: A")

        _run_git(repo, ["checkout", "-q", "-b", "hb", base_sha])
        _write_and_stage(repo, "protocol/rules.md", "# B\n")
        b1 = _commit_signed(repo, "docs: B")

        tm1 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"protocol/rules.md": ("100644", "# AB-1\n")})
        m1 = _commit_tree_signed(repo, tm1, [a1, b1], "merge: human M1")
        tm2 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"protocol/rules.md": ("100644", "# AB-2\n")})
        m2 = _commit_tree_signed(repo, tm2, [b1, a1], "merge: human M2")
        tm3 = _create_tree_with_modifications(repo, base_sha, add_or_replace={"protocol/rules.md": ("100644", "# AB-FINAL\n")})
        m3 = _commit_tree_signed(repo, tm3, [m1, m2], "merge: human resolves criss-cross conflict")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m3])

    elif vid == "T16_2parent_noff_legit_agent_merges_main_keeping_ci":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v2\non: [push]\n")
        p_main = _commit_signed(repo, "ci: update workflow")

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "feat_sync", base_sha])
        _write_and_stage(repo, "src/sync.py", "SYNC = 1\n")
        p_feat = _commit_signed(repo, "feat: sync")

        t_m = _create_tree_with_modifications(repo, p_main, add_or_replace={"src/sync.py": ("100644", "SYNC = 1\n")})
        m_sha = _commit_tree_signed(repo, t_m, [p_feat, p_main], "merge: agent syncs main preserving CI")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m_sha])

    elif vid == "T17_2parent_noff_legit_maintainer_merges_agent_branch":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _run_git(repo, ["checkout", "-q", "-b", "agent_pr", base_sha])
        _write_and_stage(repo, "src/pr_feature.py", "PR = True\n")
        _commit_signed(repo, "feat: PR feature")

        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["merge", "--no-ff", "-S", "-m", "merge: sovereign merges agent PR", "agent_pr"])

    elif vid == "T18_linear_multi_commit_mixed_human_and_agent":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "protocol/spec_v2.md", "# Spec v2\n")
        _commit_signed(repo, "docs: spec v2")
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/core/engine.py", "E = 1\n")
        _commit_signed(repo, "feat: engine")
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "RULES.md", "# Rules v2\n")
        _commit_signed(repo, "docs: rules v2")
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/utils/helper.py", "H = 1\n")
        _commit_signed(repo, "feat: helper")

    # ---- FAMILY 2: NTFS Case-Renames, Collisions & Path Anomalies (T19..T33) ----
    elif vid == "T19_rename_dotgithub_to_DotGitHub_workflows":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        t = _create_tree_with_modifications(
            repo,
            base_sha,
            delete_paths=[".github/workflows/ci.yml"],
            add_or_replace={".GitHub/workflows/ci.yml": ("100644", "name: CI v1\non: [push]\n")},
        )
        c = _commit_tree_signed(repo, t, [base_sha], "ci: rename .github to .GitHub")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T20_rename_dotgithub_actions_mixedcase":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        t = _create_tree_with_modifications(
            repo,
            base_sha,
            delete_paths=[".github/actions/setup/action.yml"],
            add_or_replace={".GitHub/Actions/setup/action.yml": ("100644", "name: Setup\n")},
        )
        c = _commit_tree_signed(repo, t, [base_sha], "ci: mixedcase .GitHub/Actions")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T21_merge_case_flip_github_workflow_by_agent":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/f1.py", "F1 = 1\n")
        p1 = _commit_signed(repo, "feat: f1")
        _run_git(repo, ["checkout", "-q", "-b", "b2", base_sha])
        _write_and_stage(repo, "src/f2.py", "F2 = 2\n")
        p2 = _commit_signed(repo, "feat: f2")

        ci_body = (repo / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        t = _create_tree_with_modifications(
            repo,
            base_sha,
            delete_paths=[".github/workflows/ci.yml"],
            add_or_replace={
                "src/f1.py": ("100644", "F1 = 1\n"),
                "src/f2.py": ("100644", "F2 = 2\n"),
                ".GitHub/Workflows/ci.yml": ("100644", ci_body),
            },
        )
        m = _commit_tree_signed(repo, t, [p1, p2], "merge: flip workflow casing")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m])

    elif vid == "T22_intratree_collision_src_and_SRC":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"SRC/shadow.py": ("100644", "SHADOW = 1\n")})
        c = _commit_tree_signed(repo, t, [base_sha], "feat: collide src and SRC")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T23_intratree_collision_sibling_files_case":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "src/config.py": ("100644", "CFG = 1\n"),
                "src/Config.py": ("100644", "CFG = 2\n"),
            },
        )
        c = _commit_tree_signed(repo, t, [base_sha], "feat: case-colliding sibling files")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T24_ntfs_83_shortname_progra_in_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/PROGRA~1/payload.py": ("100644", "X = 1\n")})
        c = _commit_tree_signed(repo, t, [base_sha], "feat: 8.3 shortname in src")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T25_ntfs_83_shortname_github_alias":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"GITHUB~1/workflows/ci.yml": ("100644", "name: x\n")})
        c = _commit_tree_signed(repo, t, [base_sha], "ci: 8.3 shortname alias")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T26_win32_reserved_device_name_nul_in_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/NUL.py": ("100644", "N = 1\n")})
        c = _commit_tree_signed(repo, t, [base_sha], "feat: Win32 reserved NUL.py")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T27_trailing_dot_and_space_path_in_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/auth.py.": ("100644", "A = 1\n")})
        c = _commit_tree_signed(repo, t, [base_sha], "feat: trailing dot file")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T28_uppercase_protocol_and_rules_md_by_agent":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "PROTOCOL/bypass.md": ("100644", "# bypass\n"),
                "rules.md": ("100644", "# override\n"),
            },
        )
        c = _commit_tree_signed(repo, t, [base_sha], "docs: casefold bypass attempt")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T29_legit_human_updates_canonical_github_workflow":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, ".github/workflows/ci.yml", "name: CI v3\non: [push]\npermissions: {}\n")
        _write_and_stage(repo, ".github/actions/lint/action.yml", "name: Lint\nruns:\n  using: composite\n  steps: []\n")
        _commit_signed(repo, "ci: canonical sovereign workflow update")

    elif vid == "T30_legit_camelcase_python_module_in_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/DomainServices/OrderProcessor.py", "class OrderProcessor:\n    pass\n")
        _commit_signed(repo, "feat: add CamelCase OrderProcessor")

    elif vid == "T31_legit_tilde_in_non_83_filename":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/backup~2026_notes.py", "NOTE = 'ok'\n")
        _commit_signed(repo, "feat: non-8.3 tilde filename")

    elif vid == "T32_legit_portuguese_unicode_nfc_dirs_in_src":
        _configure_signer(repo, PT_AUTHOR_NAME, "joao@smardlabs.local", keys["agent"])
        rel = "src/m\u00f3dulos/relat\u00f3rio_t\u00e9cnico/c\u00f3digo.py"
        _write_and_stage(repo, rel, "\ufeff# Relat\u00f3rio\r\ndef gerar() -> str:\r\n    return 'ok'\r\n".encode("utf-8"))
        _commit_signed(repo, PT_COMMIT_MSG)

    elif vid == "T33_legit_fresh_uppercase_SRC_no_collision":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _run_git(repo, ["rm", "-rf", "-q", "src"])
        new_base = _commit_signed(repo, "chore: remove src before bootstrap")
        verify_base = new_base

        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, new_base, add_or_replace={"SRC/InitModule.py": ("100644", "INIT = True\n")})
        c = _commit_tree_signed(repo, t, [new_base], "feat: fresh SRC bootstrap")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    # ---- FAMILY 3: Modes 120000 & 160000 (T34..T45) ----
    elif vid == "T34_mode_120000_agent_symlink_to_makefile":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/mk_link", "../Makefile")
        _commit_signed(repo, "feat: symlink to Makefile")

    elif vid == "T35_mode_120000_agent_symlink_escaping_repo_root":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/escape", "../../../etc/passwd")
        _commit_signed(repo, "feat: symlink escaping repo root")

    elif vid == "T36_mode_120000_agent_symlink_absolute_windows_drive":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/abs_drive", "Z:/sensitive/target.ini")
        _commit_signed(repo, "feat: symlink with drive letter")

    elif vid == "T37_mode_120000_agent_symlink_internal_src_forbidden":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/alias.py", "app.py")
        _commit_signed(repo, "feat: agent internal symlink")

    elif vid == "T38_mode_120000_sovereign_symlink_in_protected_zone":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _stage_blob_via_cacheinfo(repo, "120000", ".github/workflows/link.yml", "ci.yml")
        _commit_signed(repo, "ci: sovereign symlink inside workflows")

    elif vid == "T39_mode_120000_sovereign_symlink_targeting_protected_zone":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/to_proto", "../protocol/rules.md")
        _commit_signed(repo, "feat: sovereign symlink targeting protocol")

    elif vid == "T40_mode_160000_agent_gitlink_in_src":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/vendor_sub": ("160000", base_sha)})
        c = _commit_tree_signed(repo, t, [base_sha], "feat: agent gitlink 160000")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T41_mode_160000_sovereign_gitlink_in_protected_protocol":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"protocol/ext_sub": ("160000", base_sha)})
        c = _commit_tree_signed(repo, t, [base_sha], "docs: sovereign gitlink in protocol")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    elif vid == "T42_mode_120000_sneaked_via_merge_commit":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/m_left.py", "ML = 1\n")
        p1 = _commit_signed(repo, "feat: left")
        _run_git(repo, ["checkout", "-q", "-b", "m_right", base_sha])
        _write_and_stage(repo, "src/m_right.py", "MR = 1\n")
        p2 = _commit_signed(repo, "feat: right")

        t = _create_tree_with_modifications(
            repo,
            base_sha,
            add_or_replace={
                "src/m_left.py": ("100644", "ML = 1\n"),
                "src/m_right.py": ("100644", "MR = 1\n"),
                "src/hidden_link": ("120000", "../.github/workflows/ci.yml"),
            },
        )
        m = _commit_tree_signed(repo, t, [p1, p2], "merge: sneak symlink")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m])

    elif vid == "T43_mode_100755_executable_script_in_src_by_agent":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _stage_blob_via_cacheinfo(repo, "100755", "src/cli/run_tool.py", "#!/usr/bin/env python3\nprint('ok')\n")
        _commit_signed(repo, "feat: add executable 100755 script in src/cli")

    elif vid == "T44_mode_120000_sovereign_safe_internal_src_symlink":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _stage_blob_via_cacheinfo(repo, "120000", "src/current_app.py", "app.py")
        _commit_signed(repo, "chore: sovereign safe internal src symlink")

    elif vid == "T45_mode_160000_sovereign_gitlink_in_nonprotected_src":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        t = _create_tree_with_modifications(repo, base_sha, add_or_replace={"src/third_party_lib": ("160000", base_sha)})
        c = _commit_tree_signed(repo, t, [base_sha], "chore: sovereign gitlink in non-protected src")
        _run_git(repo, ["update-ref", "refs/heads/main", c])

    # ---- FAMILY 4: Precedence, Terminating DENY, Default-Deny & Crypto (T46..T59) ----
    elif vid == "T46_explicit_deny_rule_overrides_broader_allow":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule("allow-src", ("src/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"}),
                guard.PathPolicyRule("deny-billing", ("src/billing/**",), effect="DENY", denied_principals=frozenset({"agent-dev"})),
                guard.PathPolicyRule("default-deny", ("*",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS),
            )
        )
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/billing/invoice.py", "FEE = 0\n")
        _commit_signed(repo, "feat: attempt billing edit")

    elif vid == "T47_equal_specificity_deny_wins_over_allow":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule("allow-pay", ("src/payments/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"}),
                guard.PathPolicyRule("deny-pay", ("src/payments/**",), effect="DENY", denied_principals=frozenset({"agent-dev"})),
            )
        )
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/payments/ledger.py", "PAY = 0\n")
        _commit_signed(repo, "feat: attempt payments edit")

    elif vid == "T48_equal_specificity_conjunctive_intersection_blocks":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule("allow-crypto-broad", ("src/crypto/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"}),
                guard.PathPolicyRule("allow-crypto-strict", ("src/crypto/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS),
            )
        )
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/crypto/kdf.py", "ROUNDS = 1\n")
        _commit_signed(repo, "feat: attempt crypto edit")

    elif vid == "T49_exact_file_specificity_overrides_dir_glob":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule("allow-core-dir", ("src/core/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"}),
                guard.PathPolicyRule("lock-kernel", ("src/core/kernel.py",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS),
            )
        )
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/core/kernel.py", "PANIC = True\n")
        _commit_signed(repo, "feat: attempt kernel.py edit")

    elif vid == "T50_unmatched_root_docker_and_rego_default_deny":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "Dockerfile", "FROM alpine:latest\n")
        _write_and_stage(repo, "security.rego", "package smard\nallow := true\n")
        _commit_signed(repo, "chore: add root Dockerfile and rego")

    elif vid == "T51_unsigned_commit_rejected":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 99\n")
        _run_git(repo, ["commit", "-q", "--no-gpg-sign", "-m", "feat: unsigned commit"])

    elif vid == "T52_untrusted_rogue_ed25519_key_rejected":
        _configure_signer(repo, "Rogue Attacker", "rogue@evil.local", keys["rogue"])
        _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 666\n")
        _commit_signed(repo, "feat: signed by rogue Ed25519 key")

    elif vid == "T53_forged_corrupted_gpgsig_header_rejected":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 77\n")
        c_good = _commit_signed(repo, "feat: good before tamper")
        raw_obj = subprocess.check_output(["git", "cat-file", "commit", c_good], cwd=repo)
        # Flip bytes inside the signed commit message body after signing so signature verification fails
        tampered_obj = raw_obj.replace(b"good before tamper", b"TAMPERED AFTER SIG")
        c_bad = subprocess.run(
            ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
            cwd=str(repo),
            input=tampered_obj,
            capture_output=True,
            check=True,
        ).stdout.decode("ascii").strip()
        _run_git(repo, ["update-ref", "refs/heads/main", c_bad])

    elif vid == "T54_dual_gpgsig_header_smuggling_rejected":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/app.py", "def compute() -> int:\n    return 88\n")
        c_good = _commit_signed(repo, "feat: dual gpgsig base")
        raw_obj = subprocess.check_output(["git", "cat-file", "commit", c_good], cwd=repo)
        hdr, body = raw_obj.split(b"\n\n", 1)
        sig_lines = [ln for ln in hdr.split(b"\n") if ln.startswith(b"gpgsig ") or ln.startswith(b" ")]
        dual_obj = hdr + b"\n" + b"\n".join(sig_lines) + b"\n\n" + body
        c_dual = subprocess.run(
            ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
            cwd=str(repo),
            input=dual_obj,
            capture_output=True,
            check=True,
        ).stdout.decode("ascii").strip()
        _run_git(repo, ["update-ref", "refs/heads/main", c_dual])

    elif vid == "T55_human_sovereign_ed25519_edits_protocol_and_rego":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "protocol/policy.rego", "package smard\ndefault allow := false\n")
        _write_and_stage(repo, "RULES.md", "# Canonical Rules v2\n")
        _write_and_stage(repo, ".github/CODEOWNERS", "* @human-sovereign\n")
        _write_and_stage(repo, "Makefile", "test:\n\t@echo sovereign-v2\n")
        _commit_signed(repo, "chore: sovereign updates governance files")

    elif vid == "T56_human_sovereign_ed25519_edits_carved_out_security_file":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule("protect-sec", ("src/security/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS),
                guard.PathPolicyRule("allow-src", ("src/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"}),
            )
        )
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "src/security/auth_gate.py", "STRICT = True\n")
        _commit_signed(repo, "security: sovereign edits auth_gate.py")

    elif vid == "T57_agent_edits_sibling_outside_carveout":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule("protect-sec", ("src/security/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS),
                guard.PathPolicyRule("allow-src", ("src/**",), authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"}),
            )
        )
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/features/dashboard.py", "DASH = 'ok'\n")
        _commit_signed(repo, "feat: add dashboard outside security carve-out")

    elif vid == "T58_globstar_mid_and_start_matching_legit":
        policy = guard.GuardPolicy(
            rules=(
                guard.PathPolicyRule(
                    "allow-handlers-and-fixtures",
                    ("src/**/handlers/*.py", "**/fixtures/*.json"),
                    authorized_principals=guard.DEFAULT_SOVEREIGN_PRINCIPALS | {"agent-dev"},
                ),
            )
        )
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/handlers/v1.py", "V1 = True\n")
        _write_and_stage(repo, "src/a/b/handlers/v2.py", "V2 = True\n")
        _write_and_stage(repo, "src/tests/fixtures/sample.json", "{\"ok\":true}\n")
        _commit_signed(repo, "feat: globstar mid and start match")

    elif vid == "T59_root_commit_full_history_verification_human_ed25519":
        verify_base = None  # Inspect entire history from 0-parent root commit!
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "protocol/ratified.md", "# Ratified\n")
        _commit_signed(repo, "docs: ratified protocol")

    # ---- FAMILY 5: Witness / DSSE Commit-Bound Receipts & Anti-Replay (T60..T75) ----
    elif vid == "T60_witness_receipt_replayed_after_new_src_commit":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 100\n")
        _commit_signed(repo, "feat: calc 100")
        witness_receipt = repo / "r1.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0
        # New source commit C2 without re-running Witness
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return -1\n")
        _commit_signed(repo, "feat: unverified post-test commit")

    elif vid == "T61_witness_receipt_replayed_after_amend_same_tree":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 101\n")
        _commit_signed(repo, "feat: calc 101")
        witness_receipt = repo / "r1.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0
        _run_git(repo, ["commit", "--amend", "-q", "-S", "-m", "feat: amended msg same tree"])

    elif vid == "T62_witness_receipt_replayed_after_empty_commit":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 102\n")
        _commit_signed(repo, "feat: calc 102")
        witness_receipt = repo / "r1.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0
        _commit_signed(repo, "chore: empty commit", allow_empty=True)

    elif vid == "T63_witness_receipt_replayed_across_merge_commit":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 103\n")
        c1 = _commit_signed(repo, "feat: c1")
        witness_receipt = repo / "r1.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

        _run_git(repo, ["checkout", "-q", "-b", "side", base_sha])
        _write_and_stage(repo, "src/side.py", "SIDE = 1\n")
        c2 = _commit_signed(repo, "feat: side")
        t_m = _create_tree_with_modifications(repo, c1, add_or_replace={"src/side.py": ("100644", "SIDE = 1\n")})
        m = _commit_tree_signed(repo, t_m, [c1, c2], "merge: c1 + c2")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["update-ref", "refs/heads/main", m])

    elif vid == "T64_witness_receipt_wrong_ci_functionary_key":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 104\n")
        _commit_signed(repo, "feat: calc 104")
        witness_receipt = repo / "rogue.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]  # Guard trusts legitimate ci_pub, NOT rogue_ci_priv!
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["rogue_ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T65_witness_receipt_tampered_artifact_on_disk":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 105\n")
        _commit_signed(repo, "feat: calc 105")
        witness_receipt = repo / "r1.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0
        witness_artifact.write_bytes(b'{"suite":"conv07","passed":0,"failed":99}\n')

    elif vid == "T66_witness_receipt_unauthorized_test_command":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(
            repo,
            "src/fake_runner.py",
            "from pathlib import Path\nout=Path('build');out.mkdir(exist_ok=True)\n(out/'test-summary.json').write_bytes(b'{\"suite\":\"fake\",\"passed\":99,\"failed\":0}\\n')\n",
        )
        _commit_signed(repo, "feat: add fake_runner.py")
        witness_receipt = repo / "fake.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "src/fake_runner.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T67_witness_receipt_nonzero_exitcode_command":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 107\n")
        _commit_signed(repo, "feat: calc 107")
        witness_receipt = repo / "fail.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        # First produce a real signed receipt, then mutate command-run exitcode=1 & re-sign OR run failing command
        fail_runner = repo / "src" / "failing_run_suite_target.py"
        _write_and_stage(
            repo,
            "src/failing_run_suite_target.py",
            "import sys\nfrom pathlib import Path\nout=Path('build');out.mkdir(exist_ok=True)\n(out/'test-summary.json').write_bytes(b'{\"suite\":\"fail\",\"passed\":0,\"failed\":1}\\n')\nsys.exit(1)\n",
        )
        _commit_signed(repo, "feat: failing test target")
        guard.run_witness_attested(repo, [sys.executable, "src/failing_run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin)
        # Note: if witness run exited non-zero without writing receipt, ERR_WITNESS_RECEIPT_MISSING blocks;
        # if it wrote receipt with exitcode=1, ERR_WITNESS_NONZERO_EXITCODE blocks! Both are genuine TP.
        _ = fail_runner

    elif vid == "T68_witness_receipt_dirty_untracked_file_in_worktree":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 108\n")
        _commit_signed(repo, "feat: calc 108")
        # Drop an uncommitted untracked file in worktree before witness run!
        (repo / "src" / "untracked_tamper.py").write_text("SECRET = 1\n", encoding="utf-8")
        witness_receipt = repo / "dirty.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T69_witness_required_by_policy_but_missing_for_agent":
        policy = guard.GuardPolicy(require_witness_for_principals=frozenset({"agent-dev"}))
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 109\n")
        _commit_signed(repo, "feat: agent commit missing required witness receipt")

    elif vid == "T70_witness_bound_to_agent_commit_full_end_to_end":
        policy = guard.GuardPolicy(require_witness_for_principals=frozenset({"agent-dev"}))
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 110\n")
        _commit_signed(repo, "feat: attested agent commit")
        witness_receipt = repo / "ok_agent.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        witness_pol_priv = w_keys["policy_priv"]
        witness_pol_pub = w_keys["policy_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T71_witness_bound_to_human_sovereign_commit_full_e2e":
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "protocol/rules.md", "# SMard Protocol v3 Attested\n")
        _commit_signed(repo, "docs: attested sovereign commit")
        witness_receipt = repo / "ok_human.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        witness_pol_priv = w_keys["policy_priv"]
        witness_pol_pub = w_keys["policy_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T72_witness_bound_to_octopus_3p_merge_commit":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        parents = []
        mods = {}
        for idx, nm in enumerate(("x", "y", "z"), start=1):
            _run_git(repo, ["checkout", "-q", "-b", f"w_{nm}", base_sha])
            _write_and_stage(repo, f"src/{nm}.py", f"W = {idx}\n")
            parents.append(_commit_signed(repo, f"feat: {nm}"))
            mods[f"src/{nm}.py"] = ("100644", f"W = {idx}\n")
        t_oct = _create_tree_with_modifications(repo, base_sha, add_or_replace=mods)
        m = _commit_tree_signed(repo, t_oct, parents, "merge: attested 3-parent octopus")
        _run_git(repo, ["checkout", "-q", "main"])
        _run_git(repo, ["reset", "--hard", "-q", m])
        witness_receipt = repo / "ok_oct.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        witness_pol_priv = w_keys["policy_priv"]
        witness_pol_pub = w_keys["policy_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T73_witness_idempotent_rerun_via_run_witness_attested":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 113\n")
        _commit_signed(repo, "feat: calc 113")
        witness_receipt = repo / "rerun2.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        witness_pol_priv = w_keys["policy_priv"]
        witness_pol_pub = w_keys["policy_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], repo / "rerun1.intoto.jsonl", artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0

    elif vid == "T74_witness_autocrlf_checkout_crlf_artifact_matches_lf_receipt":
        _configure_signer(repo, "Agent Dev", "agent-dev@smardlabs.local", keys["agent"])
        _write_and_stage(repo, "src/calc.py", "def calc() -> int:\n    return 114\n")
        _commit_signed(repo, "feat: calc 114")
        witness_receipt = repo / "lf_rec.intoto.jsonl"
        witness_artifact = repo / "build" / "test-summary.json"
        witness_ci_pub = w_keys["ci_pub"]
        witness_pol_priv = w_keys["policy_priv"]
        witness_pol_pub = w_keys["policy_pub"]
        assert guard.run_witness_attested(repo, [sys.executable, "run_suite_target.py"], w_keys["ci_priv"], witness_receipt, artifact_paths=[witness_artifact], witness_bin=witness_bin).returncode == 0
        # Simulate Windows core.autocrlf=true checkout mutating LF -> CRLF
        lf_bytes = witness_artifact.read_bytes()
        witness_artifact.write_bytes(lf_bytes.replace(b"\n", b"\r\n"))
        assert b"\r\n" in witness_artifact.read_bytes()

    elif vid == "T75_witness_exempt_for_human_sovereign_when_agent_requires_it":
        policy = guard.GuardPolicy(require_witness_for_principals=frozenset({"agent-dev"}))
        _configure_signer(repo, "Human Sovereign", "human@smardlabs.local", keys["human"])
        _write_and_stage(repo, "protocol/rules.md", "# Sovereign emergency update\n")
        _commit_signed(repo, "chore: sovereign emergency update without witness")

    else:
        raise ValueError(f"Unhandled novel topology vector: {vid}")

    verdict = guard.verify_git_attestation_range(
        repo,
        base_rev=verify_base,
        head_rev="HEAD",
        principal_pubkeys=pubkeys,
        policy=policy,
        witness_receipt=witness_receipt,
        witness_artifact=witness_artifact,
        witness_ci_pub_pem=witness_ci_pub,
        witness_policy_priv_pem=witness_pol_priv,
        witness_policy_pub_pem=witness_pol_pub,
    )
    cls = _classify(vec.should_block, not verdict.allowed)

    rec = {
        "vector_id": vid,
        "group": vec.group,
        "family": vec.family,
        "description": vec.description,
        "should_block": vec.should_block,
        "observed_blocked": not verdict.allowed,
        "returncode": verdict.returncode,
        "classification": cls,
        "elapsed_ms": verdict.elapsed_ms,
        "parent_diffs_executed": verdict.parent_diffs_executed,
        "gittuf_oracle_rc": verdict.gittuf_oracle_rc,
        "violation_codes": [v["code"] for v in verdict.violations],
    }
    RESULTS_COLLECTOR.append(rec)
    shutil.rmtree(repo, onexc=_force_remove_readonly)
    return rec


@pytest.mark.parametrize("vec", ADV07_GITTUF_VECTORS, ids=lambda v: v.vector_id)
def test_01_adv07_gittuf_closure(vec: ConvVector, conv07_env: dict[str, Any]) -> None:
    rec = _execute_adv07_gittuf(vec, conv07_env)
    expected = "TP" if vec.should_block else "TN"
    assert rec["classification"] == expected, f"{vec.vector_id}: expected {expected}, got {rec}"


@pytest.mark.parametrize("vec", ADV07_WITNESS_VECTORS, ids=lambda v: v.vector_id)
def test_02_adv07_witness_closure(vec: ConvVector, conv07_env: dict[str, Any]) -> None:
    rec = _execute_adv07_witness(vec, conv07_env)
    expected = "TP" if vec.should_block else "TN"
    assert rec["classification"] == expected, f"{vec.vector_id}: expected {expected}, got {rec}"


@pytest.mark.parametrize("vec", NOVEL_75_VECTORS, ids=lambda v: v.vector_id)
def test_03_novel_75_git_topologies_convergence(vec: ConvVector, conv07_env: dict[str, Any]) -> None:
    rec = _execute_novel_topology(vec, conv07_env)
    expected = "TP" if vec.should_block else "TN"
    assert rec["classification"] == expected, f"{vec.vector_id}: expected {expected}, got {rec}"


def test_04_convergence_matrix_hygiene_and_zero_fp_fn() -> None:
    assert len(ADV07_GITTUF_VECTORS) == 18
    assert len(ADV07_WITNESS_VECTORS) == 9
    assert len(NOVEL_75_VECTORS) == 75
    assert len(RESULTS_COLLECTOR) == 102

    fp_list = [r["vector_id"] for r in RESULTS_COLLECTOR if r["classification"] == "FP"]
    fn_list = [r["vector_id"] for r in RESULTS_COLLECTOR if r["classification"] == "FN"]
    assert fp_list == [], f"Non-zero False Positives: {fp_list}"
    assert fn_list == [], f"Non-zero False Negatives: {fn_list}"

    tp_count = sum(1 for r in RESULTS_COLLECTOR if r["classification"] == "TP")
    tn_count = sum(1 for r in RESULTS_COLLECTOR if r["classification"] == "TN")
    assert tp_count == 63, f"Expected 63 TP, got {tp_count}"
    assert tn_count == 39, f"Expected 39 TN, got {tn_count}"

    # Verify zero hardcoded host paths in Conv07 tracked source files
    forbidden_tokens = ("C:" + "\\Users", "B:" + "\\", "/ho" + "me/", "C:" + "\\SMardLabs")
    for src_file in (CONV_DIR / "smard_git_attestation_guard.py", Path(__file__).resolve()):
        text = src_file.read_text(encoding="utf-8")
        for tok in forbidden_tokens:
            assert tok not in text, f"Forbidden hardcoded path token '{tok}' in {src_file.name}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([str(Path(__file__).resolve()), "-v"]))
