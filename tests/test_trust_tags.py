"""Tests for trust tag hierarchy."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from firewall.trust import TrustLevel, ContentSource, tag_content


class TestTrustTags:

    def test_user_instruction_is_l0(self):
        source = ContentSource(name="user_prompt", source_type="user_instruction")
        assert tag_content(source) == TrustLevel.L0_HUMAN

    def test_system_policy_is_l1(self):
        source = ContentSource(name="sys_conf", source_type="system_policy")
        assert tag_content(source) == TrustLevel.L1_APP_CONFIG

    def test_repository_file_is_l2(self):
        source = ContentSource(name=".cursorrules", source_type="repository_file")
        assert tag_content(source) == TrustLevel.L2_REPOSITORY

    def test_unknown_source_is_l4(self):
        source = ContentSource(name="untrusted", source_type="unknown")
        assert tag_content(source) == TrustLevel.L4_UNKNOWN
