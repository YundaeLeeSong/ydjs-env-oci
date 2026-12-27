"""
Unit test suite for the OCI Local Control Plane CLI Manager (ydjs_env_oci.cli).

Verifies all five architectural layers and seven bug-preventing design patterns
strictly offline using mocked subprocess, questionary, and temporary filesystem
fixtures with zero live cloud mutations.
"""

from __future__ import annotations

import argparse
import datetime
import io
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from ydjs_env_oci import cli as oci_mgr

# [RFC 5737 Synthetic Network Fixtures]
#
# These IPv4 strings are intentionally hardcoded as deterministic offline test
# inputs rather than real infrastructure addresses. Per IETF RFC 5737, the
# 192.0.2.0/24 (TEST-NET-1), 198.51.100.0/24 (TEST-NET-2), and 203.0.113.0/24
# (TEST-NET-3) blocks are permanently reserved and unroutable on the public
# internet, so they can never map to a real workstation or OCI VM.
#
# Because this test suite mocks every OCI call offline and opens no network
# sockets, fixed synthetic IPs keep CIDR matching, rotation diffs (old -> new),
# and output assertions reproducible across machines. Wrapping each default in
# os.environ.get(...) adds an optional local override hook at runtime so custom
# IPs can be injected from the caller environment without editing tracked code.
TEST_WORKSTATION_IP = os.environ.get("OCI_TEST_WORKSTATION_IP", "203.0.113.10")  # RFC 5737 TEST-NET-3
TEST_WORKSTATION_CIDR = f"{TEST_WORKSTATION_IP}/32"                               # Host CIDR
TEST_ROTATED_IP = os.environ.get("OCI_TEST_ROTATED_IP", "203.0.113.20")          # RFC 5737 TEST-NET-3
TEST_ROTATED_CIDR = f"{TEST_ROTATED_IP}/32"                                       # Rotated Host CIDR
TEST_VM_IP_1 = os.environ.get("OCI_TEST_VM_IP_1", "198.51.100.11")               # RFC 5737 TEST-NET-2
TEST_VM_IP_2 = os.environ.get("OCI_TEST_VM_IP_2", "198.51.100.12")               # RFC 5737 TEST-NET-2
TEST_VM_IP_3 = os.environ.get("OCI_TEST_VM_IP_3", "198.51.100.13")               # RFC 5737 TEST-NET-2
TEST_VM_IP_4 = os.environ.get("OCI_TEST_VM_IP_4", "198.51.100.14")               # RFC 5737 TEST-NET-2


# [Shared Test Fixtures]
#
# Provides reusable offline console presenters, synthetic ComputeInstance and
# VcnSummary records, and isolated temporary ~/.ssh and ~/.oci directories.
def _make_presenter(width: int = 120) -> tuple[oci_mgr.RichPresenter, io.StringIO, io.StringIO]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    out_con = Console(file=out_buf, width=width, force_terminal=False, color_system=None)
    err_con = Console(file=err_buf, width=width, force_terminal=False, color_system=None)
    return oci_mgr.RichPresenter(stdout_console=out_con, stderr_console=err_con), out_buf, err_buf


def _sample_instance(
    *,
    inst_id: str = "ocid1.instance.oc1..mock1",
    name: str = "amd-e2-oracle",
    state: str = "RUNNING",
    shape: str = "VM.Standard.E2.1.Micro",
    ocpus: float | None = 1.0,
    memory_gb: float | None = 1.0,
    public_ip: str | None = "192.0.2.10",
    private_ip: str = "10.0.0.10",
    subnet_id: str = "ocid1.subnet.oc1..s1",
    image_name: str = "Oracle-Linux-9.4-Minimal-2026.01.01-0",
) -> oci_mgr.ComputeInstance:
    return oci_mgr.ComputeInstance(
        id=inst_id,
        display_name=name,
        state=state,
        shape=shape,
        ocpus=ocpus,
        memory_gb=memory_gb,
        availability_domain="MOCK:AD-1",
        compartment_id="ocid1.compartment.oc1..c1",
        public_ips=(public_ip,) if public_ip else (),
        private_ips=(private_ip,),
        subnet_ids=(subnet_id,),
        image_id="ocid1.image.oc1..img1",
        image_name=image_name,
        boot_volume_gb=47,
    )


def _sample_vcn(
    *,
    vcn_id: str = "ocid1.vcn.oc1..v1",
    name: str = "vcn-prod",
    cidr: str = "10.0.0.0/16",
) -> oci_mgr.VcnSummary:
    return oci_mgr.VcnSummary(
        id=vcn_id,
        display_name=name,
        compartment_id="ocid1.compartment.oc1..c1",
        cidr_blocks=(cidr,),
        dns_label="vcnprod",
        state="AVAILABLE",
        subnet_count=1,
        attached_instance_count=0,
    )


def _sample_snapshot(
    *,
    plan_type: str = "FREE_TIER",
    upgrade_state: str = "",
    vcn_count_active: int = 0,
    vcn_limit: int = 2,
    amd_micro_active: int = 0,
    amd_micro_limit: int = 2,
    arm_ocpus_active: float = 0.0,
    arm_ram_active: float = 0.0,
    storage_used_gb: int = 0,
    storage_free_limit_gb: int = 200,
    has_budget_alert: bool = False,
    min_budget_amount: float | None = None,
    total_cost: float = 0.0,
    currency: str = "USD",
) -> oci_mgr.QuotaSnapshot:
    return oci_mgr.QuotaSnapshot(
        plan_type=plan_type,
        upgrade_state=upgrade_state,
        vcn_count_active=vcn_count_active,
        vcn_limit=vcn_limit,
        amd_micro_active=amd_micro_active,
        amd_micro_limit=amd_micro_limit,
        arm_ocpus_active=arm_ocpus_active,
        arm_ram_active=arm_ram_active,
        storage_used_gb=storage_used_gb,
        storage_free_limit_gb=storage_free_limit_gb,
        has_budget_alert=has_budget_alert,
        min_budget_amount=min_budget_amount,
        total_cost=total_cost,
        currency=currency,
    )


# =============================================================================
# 1. INTERACTIVE PROMPTER ADAPTER & TEMPLATE METHOD BOUNDARY TESTS
# =============================================================================


class TestInteractivePrompter:
    """Verify _CANCEL_SENTINEL eliminates the raw questionary 'Cancel' string bug."""

    def test_select_one_cancel_choice_raises_user_cancelled(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        fake_q = MagicMock()
        fake_q.ask.return_value = oci_mgr._CANCEL_SENTINEL
        with patch.object(oci_mgr.questionary, "select", return_value=fake_q) as mock_sel:
            with pytest.raises(oci_mgr.UserCancelled):
                prompter.select_one("Pick VM:", [("vm-1", {"id": "1"})])
            choices = mock_sel.call_args.kwargs["choices"]
            assert choices[-1].title == "Cancel"
            assert choices[-1].value is oci_mgr._CANCEL_SENTINEL

    def test_select_one_ctrl_c_none_raises_user_cancelled(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        fake_q = MagicMock()
        fake_q.ask.return_value = None
        with patch.object(oci_mgr.questionary, "select", return_value=fake_q):
            with pytest.raises(oci_mgr.UserCancelled):
                prompter.select_one("Pick VM:", [("vm-1", {"id": "1"})])

    def test_select_one_returns_typed_payload(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        payload = {"id": "ocid1.instance.oc1..1"}
        fake_q = MagicMock()
        fake_q.ask.return_value = payload
        with patch.object(oci_mgr.questionary, "select", return_value=fake_q):
            res = prompter.select_one("Pick VM:", [("vm-1", payload)])
            assert res is payload

    def test_select_one_skips_disabled_default_and_passes_disabled_reasons(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        fake_q = MagicMock()
        fake_q.ask.return_value = "append_rule"
        with patch.object(oci_mgr.questionary, "select", return_value=fake_q) as mock_sel:
            res = prompter.select_one(
                "Pick op:",
                [("Sync IP", "refresh_ip"), ("Add rule", "append_rule")],
                default_index=0,
                disabled_reasons=["already synced: 1/1 NSGs", None],
            )
            assert res == "append_rule"
            choices = mock_sel.call_args.kwargs["choices"]
            default_ch = mock_sel.call_args.kwargs["default"]
            assert choices[0].disabled == "already synced: 1/1 NSGs"
            assert choices[1].disabled is None
            assert default_ch is choices[1]
            # Verify Questionary's InquirerControl accepts the resolved default_choice without ValueError
            ic = oci_mgr.questionary.prompts.common.InquirerControl(
                choices, default=default_ch, initial_choice=default_ch
            )
            assert ic.get_pointed_at().value == "append_rule"

    def test_select_many_returns_selected_and_handles_ctrl_c(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        choices = [
            oci_mgr.questionary.Separator("--- Scope ---"),
            oci_mgr.questionary.Choice("A", value="a", checked=True),
            oci_mgr.questionary.Choice("B", value="b", checked=False, disabled="blocked"),
        ]
        fake_q = MagicMock()
        fake_q.ask.return_value = ["a"]
        with patch.object(oci_mgr.questionary, "checkbox", return_value=fake_q):
            assert prompter.select_many("Toggle:", choices) == ["a"]

        fake_cancel = MagicMock()
        fake_cancel.ask.return_value = None
        with patch.object(oci_mgr.questionary, "checkbox", return_value=fake_cancel):
            with pytest.raises(oci_mgr.UserCancelled):
                prompter.select_many("Toggle:", choices)

        with pytest.raises(oci_mgr.UserCancelled):
            prompter.select_many("Toggle:", [oci_mgr.questionary.Choice("Locked", value="x", disabled="locked")])

    def test_select_one_headless_raises_missing_argument(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=False)
        with pytest.raises(oci_mgr.MissingArgumentError, match="--instance-id"):
            prompter.select_one("Pick VM:", [("vm-1", "1")], field_hint="--instance-id")

    def test_confirm_ctrl_c_raises_user_cancelled(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        fake_q = MagicMock()
        fake_q.ask.return_value = None
        with patch.object(oci_mgr.questionary, "confirm", return_value=fake_q):
            with pytest.raises(oci_mgr.UserCancelled):
                prompter.confirm("Proceed?")

    def test_text_validated_trims_and_handles_ctrl_c(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        fake_ok = MagicMock()
        fake_ok.ask.return_value = "  443  "
        with patch.object(oci_mgr.questionary, "text", return_value=fake_ok):
            assert prompter.text_validated("Port:", oci_mgr.AlwaysFreePolicyEngine.validate_port) == "443"

        fake_cancel = MagicMock()
        fake_cancel.ask.return_value = None
        with patch.object(oci_mgr.questionary, "text", return_value=fake_cancel):
            with pytest.raises(oci_mgr.UserCancelled):
                prompter.text_validated("Port:", oci_mgr.AlwaysFreePolicyEngine.validate_port)

    def test_require_typed_confirmation(self) -> None:
        prompter = oci_mgr.InteractivePrompter(is_interactive=True)
        fake_q = MagicMock()
        fake_q.ask.return_value = "vcn-prod"
        with patch.object(oci_mgr.questionary, "text", return_value=fake_q):
            assert prompter.require_typed_confirmation("Type name:", "vcn-prod") is True
            assert prompter.require_typed_confirmation("Type name:", "vcn-other") is False


class TestOciCommandTemplateMethod:
    """Verify OciCommand.run enforces cancellation, dry-run, and missing-arg exits."""

    def test_cancelled_command_exits_zero(self) -> None:
        class CancellingCmd(oci_mgr.OciCommand):
            name = "cancel-test"

            def resolve_inputs(self, ctx: oci_mgr.CommandContext) -> Any:
                raise oci_mgr.UserCancelled()

            def apply_cloud(self, ctx: oci_mgr.CommandContext, plan: Any) -> Any:
                raise AssertionError("apply_cloud must not execute after cancellation")

        presenter, out_buf, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=MagicMock(),
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(),
        )
        assert CancellingCmd().run(ctx) == 0
        assert "Cancelled. No changes made." in out_buf.getvalue()

    def test_dry_run_skips_apply_cloud(self) -> None:
        apply_spy = MagicMock()

        class DryRunCmd(oci_mgr.OciCommand):
            name = "dry-test"

            def confirm_or_dry_run(self, ctx: oci_mgr.CommandContext, plan: Any) -> bool:
                return not getattr(ctx.args, "dry_run", False)

            def apply_cloud(self, ctx: oci_mgr.CommandContext, plan: Any) -> Any:
                apply_spy()
                return 0

        presenter, _, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=MagicMock(),
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(dry_run=True),
        )
        assert DryRunCmd().run(ctx) == 0
        apply_spy.assert_not_called()

    def test_missing_argument_exits_two(self) -> None:
        class MissingArgCmd(oci_mgr.OciCommand):
            name = "missing-test"

            def resolve_inputs(self, ctx: oci_mgr.CommandContext) -> Any:
                raise oci_mgr.MissingArgumentError("Missing --vcn-id")

            def apply_cloud(self, ctx: oci_mgr.CommandContext, plan: Any) -> Any:
                return 0

        presenter, out_buf, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=MagicMock(),
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(),
        )
        assert MissingArgCmd().run(ctx) == 2
        assert "Missing --vcn-id" in out_buf.getvalue()


# =============================================================================
# 2. SINGLE-SOURCE REGISTRY & PARSER ALIAS TESTS
# =============================================================================


class TestRegistryAndParser:
    """Verify all 17 canonical CRUD commands across 4 resource domains and legacy CLI aliases."""

    def test_seventeen_canonical_commands_in_domain_group_order(self) -> None:
        registry = oci_mgr.build_registry()
        ordered = registry.ordered_commands()
        names = [c.name for c in ordered]
        groups = [c.menu_group for c in ordered]
        codes = [c.crud_code for c in ordered]
        assert names == [
            "audit",
            "doctor",
            "apikey-delete",
            "vcn-create",
            "vcn-peer",
            "vcn-secrules",
            "vcn-delete",
            "vol-create",
            "vol-backup",
            "vol-resize",
            "vol-attach",
            "vol-delete",
            "vm-create",
            "vm-power",
            "vm-bastion-ssh",
            "vm-console",
            "vm-delete",
        ]
        assert all(c.display_title and "-" not in c.display_title for c in ordered)
        assert [c.display_title for c in ordered] == [
            "Audit tenancy",
            "Check local environment",
            "Delete IAM API key",
            "Create VCN",
            "Peer two VCNs",
            "Update security rules",
            "Delete VCN",
            "Create block volume",
            "Manage volume backups",
            "Resize volume",
            "Attach or detach volume",
            "Delete volume",
            "Create VM",
            "Control VM power",
            "Enroll VM SSH via Bastion",
            "Manage VM serial console",
            "Terminate VM",
        ]
        assert groups == [
            "tenancy",
            "tenancy",
            "tenancy",
            "network",
            "network",
            "network",
            "network",
            "storage",
            "storage",
            "storage",
            "storage",
            "storage",
            "compute",
            "compute",
            "compute",
            "compute",
            "compute",
        ]
        assert codes == ["R", "R", "D", "C", "C", "U", "D", "C", "C", "U", "U", "D", "C", "U", "U", "C", "D"]

    @pytest.mark.parametrize(
        ("alias", "expected_canonical"),
        [
            ("audit-tenancy", "audit"),
            ("inventory", "audit"),
            ("instances", "audit"),
            ("network", "audit"),
            ("storage", "audit"),
            ("billing", "audit"),
            ("doctor-local", "doctor"),
            ("delete-apikey", "apikey-delete"),
            ("delete-key", "apikey-delete"),
            ("keys", "apikey-delete"),
            ("create-vcn", "vcn-create"),
            ("init-vcn", "vcn-create"),
            ("peer-vcns", "vcn-peer"),
            ("vcn-firewall", "vcn-secrules"),
            ("open-port", "vcn-secrules"),
            ("delete-vcn", "vcn-delete"),
            ("create-volume", "vol-create"),
            ("backup-volume", "vol-backup"),
            ("vol-backups", "vol-backup"),
            ("vm-boot-resize", "vol-resize"),
            ("vm-resize-bv", "vol-resize"),
            ("vol-detach", "vol-attach"),
            ("delete-volume", "vol-delete"),
            ("delete-bv", "vol-delete"),
            ("launch-vm", "vm-create"),
            ("action", "vm-power"),
            ("vm-enroll-key", "vm-bastion-ssh"),
            ("enroll-key", "vm-bastion-ssh"),
            ("console", "vm-console"),
            ("delete-vm", "vm-delete"),
            ("terminate", "vm-delete"),
        ],
    )
    def test_legacy_cli_aliases_resolve_in_registry_and_parser(
        self, alias: str, expected_canonical: str
    ) -> None:
        registry = oci_mgr.build_registry()
        parser = oci_mgr.build_parser(registry)
        resolved = registry.get(alias)
        assert resolved is not None
        assert resolved.name == expected_canonical
        parsed = parser.parse_args([alias])
        assert parsed.command == alias

    def test_build_interactive_menu_choices_uses_styled_tuples_and_cli_hints(self) -> None:
        registry = oci_mgr.build_registry()
        choices = oci_mgr.build_interactive_menu_choices(registry)
        separators = [c for c in choices if isinstance(c, oci_mgr.questionary.Separator)]
        cmd_choices = [
            c
            for c in choices
            if isinstance(c, oci_mgr.questionary.Choice) and isinstance(c.value, oci_mgr.OciCommand)
        ]
        exit_choice = choices[-1]
        assert len(separators) == 5
        assert len(cmd_choices) == 17
        assert exit_choice.value is oci_mgr._CANCEL_SENTINEL

        defined_classes = {f"class:{rule[0]}" for rule in oci_mgr.INTERACTIVE_MENU_STYLE.style_rules}
        # Confirm custom style merges cleanly and InquirerControl renders all styled tokens offline
        from questionary.styles import merge_styles_default

        merged = merge_styles_default([oci_mgr.INTERACTIVE_MENU_STYLE])
        assert merged is not None
        ic = oci_mgr.questionary.prompts.common.InquirerControl(choices)
        tokens = ic._get_choice_tokens()
        assert any(cls == "class:cmd_token" and txt == "[vcn-secrules]" for cls, txt in tokens)

        for ch in cmd_choices:
            assert isinstance(ch.title, list)
            assert len(ch.title) == 4
            style_classes = [tok[0] for tok in ch.title]
            assert style_classes[0] in {"class:crud_r", "class:crud_c", "class:crud_u", "class:crud_d"}
            assert style_classes[1:] == ["class:cmd_label", "class:cmd_desc", "class:cmd_token"]
            assert all(cls in defined_classes for cls in style_classes)
            rendered = "".join(tok[1] for tok in ch.title)
            assert f"[{ch.value.name}]" in rendered
            # Keep total line length including 3-char Questionary pointer strictly under 120 columns
            assert len(rendered) + 3 <= 116


# =============================================================================
# 3. PURE ALWAYS FREE POLICY ENGINE & SHAPE STRATEGY TESTS
# =============================================================================


class TestAlwaysFreePolicyEngine:
    """Verify tier-adaptive quotas, Option C1 budget guard, CIDR, and validators."""

    def test_recommended_arm_sizing_enforces_option_c1_budget_guard(self) -> None:
        policy = oci_mgr.AlwaysFreePolicyEngine()
        free_snap = _sample_snapshot(plan_type="FREE_TIER", has_budget_alert=True)
        unknown_snap = _sample_snapshot(plan_type="UNKNOWN", has_budget_alert=True)
        payg_no_budget = _sample_snapshot(plan_type="PAYG", has_budget_alert=False, min_budget_amount=None)
        payg_high_budget = _sample_snapshot(plan_type="PAYG", has_budget_alert=False, min_budget_amount=25.0)
        payg_guarded = _sample_snapshot(plan_type="PAYG", has_budget_alert=True, min_budget_amount=1.0)

        assert policy.recommended_arm_sizing(free_snap) == (1.0, 6.0)
        assert policy.recommended_arm_sizing(unknown_snap) == (1.0, 6.0)
        assert policy.recommended_arm_sizing(payg_no_budget) == (1.0, 6.0)
        assert policy.recommended_arm_sizing(payg_high_budget) == (1.0, 6.0)
        assert policy.recommended_arm_sizing(payg_guarded) == (2.0, 12.0)

    def test_build_quota_snapshot_detects_active_budget_and_dynamic_vcn_limit(self) -> None:
        policy = oci_mgr.AlwaysFreePolicyEngine()
        audit = {
            "quota_billing": {
                "plan_type": "PAYG",
                "upgrade_state": "UPGRADED",
                "vcn_limit": 50,
                "budgets": [
                    {"lifecycle-state": "INACTIVE", "amount": 0.50},
                    {"lifecycle-state": "ACTIVE", "amount": 1.00},
                ],
                "total_cost": 0.0,
                "currency": "USD",
            },
            "vcn_summaries": [_sample_vcn()],
            "instances": [
                _sample_instance(name="amd-e2-oracle", shape="VM.Standard.E2.1.Micro"),
                _sample_instance(
                    inst_id="ocid1.instance.oc1..arm1",
                    name="arm-a1-oracle",
                    shape="VM.Standard.A1.Flex",
                    ocpus=2.0,
                    memory_gb=12.0,
                ),
                _sample_instance(
                    inst_id="ocid1.instance.oc1..dead",
                    name="old-vm",
                    state="TERMINATED",
                    shape="VM.Standard.E2.1.Micro",
                ),
            ],
            "storage_summary": {"total_gb": 94, "free_storage_limit_gb": 200},
        }
        snap = policy.build_quota_snapshot(audit)
        assert snap.plan_type == "PAYG"
        assert snap.vcn_count_active == 1
        assert snap.vcn_limit == 50
        assert snap.amd_micro_active == 1
        assert snap.arm_ocpus_active == 2.0
        assert snap.arm_ram_active == 12.0
        assert snap.has_budget_alert is True
        assert snap.min_budget_amount == 1.0

    def test_evaluate_quota_tag_covers_all_four_classifications(self) -> None:
        policy = oci_mgr.AlwaysFreePolicyEngine()

        free_snap = _sample_snapshot(plan_type="FREE_TIER", vcn_limit=2, storage_used_gb=94)
        tag_ok, _, _ = policy.evaluate_quota_tag(free_snap, add_arm_ocpus=1.0, add_arm_ram=6.0, add_storage_gb=47)
        assert tag_ok == "[WITHIN FREE QUOTA]"

        tag_block, _, _ = policy.evaluate_quota_tag(free_snap, add_arm_ocpus=3.0, add_arm_ram=18.0)
        assert tag_block == "[AT FREE CAP - BLOCKED BY TIER]"

        payg_snap = _sample_snapshot(
            plan_type="PAYG",
            vcn_limit=50,
            arm_ocpus_active=2.0,
            arm_ram_active=12.0,
            storage_used_gb=141,
            has_budget_alert=True,
            min_budget_amount=1.0,
        )
        tag_payg_zero, _, _ = policy.evaluate_quota_tag(payg_snap, add_arm_ocpus=2.0, add_arm_ram=12.0, add_storage_gb=47)
        assert tag_payg_zero == "[WITHIN PAYG $0.00 RANGE]"

        tag_paid, _, _ = policy.evaluate_quota_tag(payg_snap, add_arm_ocpus=3.0, add_arm_ram=18.0)
        assert tag_paid == "[ABOVE FREE CEILING - PAID ALLOCATION]"

        tag_paid_shape, _, _ = policy.evaluate_quota_tag(payg_snap, is_paid_shape=True)
        assert tag_paid_shape == "[ABOVE FREE CEILING - PAID ALLOCATION]"

    def test_cidr_overlap_and_next_free_suggestion(self) -> None:
        policy = oci_mgr.AlwaysFreePolicyEngine()
        existing = [
            _sample_vcn(vcn_id="v1", name="vcn-prod", cidr="10.0.0.0/16"),
            _sample_vcn(vcn_id="v2", name="vcn-nonprod", cidr="10.1.0.0/16"),
        ]
        assert policy.find_cidr_overlaps("10.0.1.0/24", existing) == [("vcn-prod", "10.0.0.0/16")]
        assert policy.find_cidr_overlaps("10.2.0.0/16", existing) == []
        assert policy.suggest_next_free_cidr(existing) == "10.2.0.0/16"

    def test_validators_enforce_oci_constraints(self) -> None:
        p = oci_mgr.AlwaysFreePolicyEngine()
        assert p.validate_dns_label("vcnprod") is True
        assert p.validate_dns_label("1bad") is not True
        assert p.validate_dns_label("too-many-chars-here") is not True

        assert p.validate_cidr("0.0.0.0/0") is True
        assert p.validate_cidr("203.0.113.5/32") is True
        assert p.validate_cidr("not-a-cidr") is not True

        assert p.validate_vcn_cidr("10.0.0.0/16") is True
        assert p.validate_vcn_cidr("10.0.0.0/30") is True
        assert p.validate_vcn_cidr("0.0.0.0/0") is not True
        assert p.validate_vcn_cidr("203.0.113.5/32") is not True

        assert p.validate_port("22") is True
        assert p.validate_port("65535") is True
        assert p.validate_port("0") is not True
        assert p.validate_port("70000") is not True

        assert p.validate_boot_gb("") is True
        assert p.validate_boot_gb("47") is True
        assert p.validate_boot_gb("50") is True
        assert p.validate_boot_gb("48") is not True
        assert p.validate_boot_gb("49") is not True

    def test_dedupe_images_keeps_minimal_visible_alongside_standard(self) -> None:
        imgs = [
            {"id": "i1", "operating-system": "Oracle Linux", "operating-system-version": "9", "display-name": "Oracle-Linux-9.5-2026.02"},
            {"id": "i2", "operating-system": "Oracle Linux", "operating-system-version": "9", "display-name": "Oracle-Linux-9.4-2026.01"},
            {"id": "i3", "operating-system": "Oracle Linux", "operating-system-version": "9", "display-name": "Oracle-Linux-9.5-Minimal-2026.02"},
        ]
        deduped = oci_mgr.AlwaysFreePolicyEngine.dedupe_images_by_variant(imgs)
        ids_and_variants = [(x["id"], x["_variant"]) for x in deduped]
        assert ids_and_variants == [("i1", "Standard"), ("i3", "Minimal")]

    def test_resolve_ordered_candidate_ads_skips_zero_quota_and_respects_prod_nonprod_order(self) -> None:
        p = oci_mgr.AlwaysFreePolicyEngine()
        ads = ["dPFL:US-ASHBURN-AD-1", "dPFL:US-ASHBURN-AD-2", "dPFL:US-ASHBURN-AD-3"]
        limit_idx = {
            "standard-e2-micro-core-count": [
                {"availability-domain": ads[0], "scope-type": "AD", "value": 0},
                {"availability-domain": ads[1], "scope-type": "AD", "value": 0},
                {"availability-domain": ads[2], "scope-type": "AD", "value": 2},
            ],
            "standard-a1-core-count": [
                {"availability-domain": ads[0], "scope-type": "AD", "value": 250},
                {"availability-domain": ads[1], "scope-type": "AD", "value": 250},
                {"availability-domain": ads[2], "scope-type": "AD", "value": 250},
            ],
            "standard-a1-memory-count": [
                {"availability-domain": ads[0], "scope-type": "AD", "value": 1666},
                {"availability-domain": ads[1], "scope-type": "AD", "value": 1666},
                {"availability-domain": ads[2], "scope-type": "AD", "value": 1666},
            ],
        }
        e2_meta = {"shape": "VM.Standard.E2.1.Micro", "quota-names": ["standard-e2-micro-core-count"]}
        a1_meta = {
            "shape": "VM.Standard.A1.Flex",
            "quota-names": ["standard-a1-core-count", "standard-a1-memory-count", "standard-a1-core-regional-count"],
        }

        # Dynamic E2 fleet anchor discovery selects the sole E2-eligible AD (AD-3) with zero hardcoding
        shapes_cat = {"VM.Standard.E2.1.Micro": e2_meta, "VM.Standard.A1.Flex": a1_meta}
        anchor_ad = p.resolve_fleet_anchor_ad(ads, shapes_cat, limit_idx)
        assert anchor_ad == ads[2]

        # E2 Micro skips AD-1 and AD-2 where OCI quota is 0
        e2_elig, e2_skip = p.resolve_ordered_candidate_ads(
            "VM.Standard.E2.1.Micro", e2_meta, ads, limit_idx, prefer_last=False, anchor_ad=anchor_ad
        )
        assert e2_elig == [ads[2]]
        assert e2_skip == [ads[0], ads[1]]

        # A1 Flex promotes E2 fleet anchor AD first for both Prod and Non-Prod while preserving fallback ADs
        a1_prod_anchored, a1_skip = p.resolve_ordered_candidate_ads(
            "VM.Standard.A1.Flex", a1_meta, ads, limit_idx, prefer_last=False, anchor_ad=anchor_ad
        )
        assert a1_prod_anchored == [ads[2], ads[0], ads[1]]
        assert a1_skip == []

        a1_nonprod_anchored, _ = p.resolve_ordered_candidate_ads(
            "VM.Standard.A1.Flex", a1_meta, ads, limit_idx, prefer_last=True, anchor_ad=anchor_ad
        )
        assert a1_nonprod_anchored == [ads[2], ads[1], ads[0]]

        # Without anchor_ad (explicit --ad-order first/last override), pure ordering still applies
        a1_prod_unanchored, _ = p.resolve_ordered_candidate_ads(
            "VM.Standard.A1.Flex", a1_meta, ads, limit_idx, prefer_last=False
        )
        assert a1_prod_unanchored == [ads[0], ads[1], ads[2]]

        assert p.is_nonprod_placement(vcn_name="vcn-prod", display_name="arm-a1-oracle", os_family="Oracle Linux") is False
        assert p.is_nonprod_placement(vcn_name="vcn-nonprod", display_name="arm-a1-ubuntu", os_family="Canonical Ubuntu") is True

        # Fault Domain selection (FD-1 for Prod, FD-3 for Non-Prod, plus explicit override)
        fds = ["FAULT-DOMAIN-1", "FAULT-DOMAIN-2", "FAULT-DOMAIN-3"]
        assert p.select_fault_domain(fds, prefer_last=False) == "FAULT-DOMAIN-1"
        assert p.select_fault_domain(fds, prefer_last=True) == "FAULT-DOMAIN-3"
        assert p.select_fault_domain([], prefer_last=False) == "FAULT-DOMAIN-1"
        assert p.select_fault_domain([], prefer_last=True) == "FAULT-DOMAIN-3"
        assert p.select_fault_domain(fds, prefer_last=True, explicit_fd="FAULT-DOMAIN-2") == "FAULT-DOMAIN-2"

    def test_guided_vm_slots_follow_prod_oracle_then_nonprod_ubuntu_order(self) -> None:
        slots = oci_mgr.AlwaysFreePolicyEngine.VM_SLOTS
        order = [(s.slot_index, s.display_name, s.os_family, s.image_variant, s.vcn_name) for s in slots]
        assert order == [
            (1, "amd-e2-oracle", "Oracle Linux", "Minimal", "vcn-prod"),
            (2, "arm-a1-oracle", "Oracle Linux", "Standard", "vcn-prod"),
            (3, "amd-e2-ubuntu", "Canonical Ubuntu", "Minimal", "vcn-nonprod"),
            (4, "arm-a1-ubuntu", "Canonical Ubuntu", "Standard", "vcn-nonprod"),
        ]

    def test_dual_table_dashboard_marks_wrong_vcn_and_wrong_ad_as_red_violation(self) -> None:
        presenter, out_buf, _ = _make_presenter(width=135)
        wrong_vcn_vm = oci_mgr.ComputeInstance(
            id="ocid1.instance.oc1..old1",
            display_name="arm-a1-ubuntu",
            state="RUNNING",
            shape="VM.Standard.A1.Flex",
            ocpus=2.0,
            memory_gb=12.0,
            availability_domain="dPFL:US-ASHBURN-AD-1",
            fault_domain="FAULT-DOMAIN-1",
            compartment_id="ocid1.comp",
            vcn_names=("large-vcn",),
            subnet_names=("large-public-subnet",),
        )
        audit = {
            "tenancy_ocid": "ocid1.comp",
            "compartments": [
                {"id": "ocid1.comp", "name": "mytenancy", "is_root": True},
                {"id": "ocid1.comp.prod", "name": "cmp-prod", "is_root": False},
            ],
            "availability_domains": ["dPFL:US-ASHBURN-AD-1", "dPFL:US-ASHBURN-AD-2", "dPFL:US-ASHBURN-AD-3"],
            "vcn_summaries": [
                oci_mgr.VcnSummary(
                    id="ocid1.vcn.prod",
                    display_name="vcn-prod",
                    compartment_id="ocid1.comp.prod",
                    cidr_blocks=("10.1.0.0/16",),
                ),
                oci_mgr.VcnSummary(
                    id="ocid1.vcn.legacy",
                    display_name="large-vcn",
                    compartment_id="ocid1.comp",
                    cidr_blocks=("10.0.0.0/16",),
                    attached_instance_count=1,
                ),
            ],
            "instances": [wrong_vcn_vm],
            "storage_summary": {"total_gb": 47, "free_storage_limit_gb": 200},
            "quota_billing": {
                "plan_type": "PAYG",
                "upgrade_state": "UPGRADED",
                "vcn_limit": 50,
                "total_cost": 0.0,
                "currency": "USD",
                "budgets": [{"lifecycle-state": "ACTIVE", "amount": 1.0}],
                "shapes": {
                    "VM.Standard.E2.1.Micro": {
                        "shape": "VM.Standard.E2.1.Micro",
                        "quota-names": ["standard-e2-micro-core-count"],
                    },
                    "VM.Standard.A1.Flex": {
                        "shape": "VM.Standard.A1.Flex",
                        "quota-names": ["standard-a1-core-count"],
                    },
                },
                "compute_limit_index": {
                    "standard-e2-micro-core-count": [
                        {"availability-domain": "dPFL:US-ASHBURN-AD-1", "scope-type": "AD", "value": 0},
                        {"availability-domain": "dPFL:US-ASHBURN-AD-2", "scope-type": "AD", "value": 0},
                        {"availability-domain": "dPFL:US-ASHBURN-AD-3", "scope-type": "AD", "value": 2},
                    ],
                    "standard-a1-core-count": [
                        {"availability-domain": "dPFL:US-ASHBURN-AD-1", "scope-type": "AD", "value": 250},
                        {"availability-domain": "dPFL:US-ASHBURN-AD-2", "scope-type": "AD", "value": 250},
                        {"availability-domain": "dPFL:US-ASHBURN-AD-3", "scope-type": "AD", "value": 250},
                    ],
                },
            },
        }
        slot_a1_ub = oci_mgr.AlwaysFreePolicyEngine.VM_SLOTS[3]
        code, detail = oci_mgr.AlwaysFreePolicyEngine.evaluate_vm_slot_compliance(
            slot_a1_ub,
            wrong_vcn_vm,
            all_ads=audit["availability_domains"],
            shapes_catalog=audit["quota_billing"]["shapes"],
            compute_limit_index=audit["quota_billing"]["compute_limit_index"],
        )
        assert code == "VIOLATION"
        assert "VCN large-vcn != vcn-nonprod" in detail
        assert "AD US-ASHBURN-AD-1 != US-ASHBURN-AD-3" in detail
        assert "FD FD-1 != FD-3" in detail

        # Verify a compliant Prod VM in E2-anchored AD-3 / FD-1 passes cleanly
        ok_prod_vm = oci_mgr.ComputeInstance(
            id="ocid1.instance.oc1..okprod",
            display_name="arm-a1-oracle",
            state="RUNNING",
            shape="VM.Standard.A1.Flex",
            ocpus=2.0,
            memory_gb=12.0,
            availability_domain="dPFL:US-ASHBURN-AD-3",
            fault_domain="FAULT-DOMAIN-1",
            compartment_id="ocid1.comp.prod",
            vcn_names=("vcn-prod",),
            subnet_names=("snet-prod",),
        )
        slot_a1_ol = oci_mgr.AlwaysFreePolicyEngine.VM_SLOTS[1]
        ok_code, ok_detail = oci_mgr.AlwaysFreePolicyEngine.evaluate_vm_slot_compliance(
            slot_a1_ol,
            ok_prod_vm,
            all_ads=audit["availability_domains"],
            shapes_catalog=audit["quota_billing"]["shapes"],
            compute_limit_index=audit["quota_billing"]["compute_limit_index"],
        )
        assert ok_code == "OK"
        assert ok_detail == "Compliant"

        presenter.render_always_free_dashboard(audit, is_cached=True)
        rendered = " ".join(out_buf.getvalue().split())
        assert "1. Always Free Quota & Budget Satisfaction (Cached)" in rendered
        assert "2. Current Status vs Framed 2-VCN / 4-VM Workflow | Anchor AD: US-ASHBURN-AD-3 (Cached)" in rendered
        assert "vcn-nonprod / FD-3" in rendered
        assert "vcn-prod / FD-1" in rendered
        assert "[VIOLATION]" in rendered
        assert "mytenancy/large-vcn" in rendered
        assert "Extra VCN 1" in rendered

    def test_workflow_table_rows_enum_scaling_and_paid_payg_extras(self) -> None:
        extra_vcns = [
            oci_mgr.VcnSummary(
                id=f"ocid1.vcn.x{i}",
                display_name=f"paid-vcn-{i:02d}",
                compartment_id="ocid1.comp.app",
                cidr_blocks=(f"10.{10 + i}.0.0/16",),
                attached_instance_count=1,
            )
            for i in range(1, 8)
        ]
        extra_vms = [
            oci_mgr.ComputeInstance(
                id=f"ocid1.inst.x{i}",
                display_name=f"paid-vm-{i:02d}",
                state="RUNNING",
                shape="VM.Standard.E4.Flex",
                ocpus=2.0,
                memory_gb=16.0,
                availability_domain="dPFL:US-ASHBURN-AD-3",
                fault_domain="FAULT-DOMAIN-2",
                compartment_id="ocid1.comp.app",
                vcn_names=(f"paid-vcn-{i:02d}",),
            )
            for i in range(1, 8)
        ]
        audit = {
            "tenancy_ocid": "ocid1.tenancy.root",
            "compartments": [
                {"id": "ocid1.tenancy.root", "name": "mytenancy", "is_root": True},
                {"id": "ocid1.comp.app", "name": "cmp-paid", "is_root": False},
            ],
            "availability_domains": ["dPFL:US-ASHBURN-AD-3"],
            "vcn_summaries": extra_vcns,
            "instances": extra_vms,
            "storage_summary": {"total_gb": 350, "free_storage_limit_gb": 200},
            "quota_billing": {
                "plan_type": "PAYG",
                "upgrade_state": "UPGRADED",
                "vcn_limit": 50,
                "total_cost": 12.50,
                "currency": "USD",
                "budgets": [{"lifecycle-state": "ACTIVE", "amount": 50.0}],
                "shapes": {"VM.Standard.E4.Flex": {"shape": "VM.Standard.E4.Flex", "billing-type": "PAID"}},
                "compute_limit_index": {},
            },
        }
        snap = oci_mgr.AlwaysFreePolicyEngine.build_quota_snapshot(audit)
        vcn_rows, vm_rows = oci_mgr.AlwaysFreePolicyEngine.build_workflow_table_rows(audit, snapshot=snap)

        # 2 guided VCNs + 5 numbered Extra VCN rows + 1 overflow summary row
        assert len(vcn_rows) == 8
        assert [r.slot_label for r in vcn_rows[2:7]] == [f"Extra VCN {i}" for i in range(1, 6)]
        assert vcn_rows[-1].kind is oci_mgr.WorkflowRowKind.SUMMARY
        assert vcn_rows[-1].slot_label == "Extra VCN (+2)"
        assert all(r.status is oci_mgr.ComplianceStatus.CUSTOM for r in vcn_rows[2:7])

        # 4 guided VMs + 5 numbered Extra VM rows + 1 overflow summary row
        assert len(vm_rows) == 10
        assert [r.slot_label for r in vm_rows[4:9]] == [f"Extra VM {i}" for i in range(1, 6)]
        assert vm_rows[-1].kind is oci_mgr.WorkflowRowKind.SUMMARY
        assert vm_rows[-1].slot_label == "Extra VM (+2)"
        assert all(r.status is oci_mgr.ComplianceStatus.CUSTOM for r in vm_rows[4:9])

        # Render dashboard and verify VCN/VM horizontal section divider and [CUSTOM] badges
        presenter, out_buf, _ = _make_presenter(width=140)
        presenter.render_always_free_dashboard(audit, is_cached=False)
        out_txt = out_buf.getvalue()
        assert "[CUSTOM]" in out_txt
        assert "Extra VCN (+2)" in out_txt
        assert "Extra VM (+2)" in out_txt
        # Rich box.HORIZONTALS + add_section() renders top, header, VCN/VM section, and bottom rules
        rule_lines = [line for line in out_txt.splitlines() if ("\u2500" * 8) in line]
        assert len(rule_lines) >= 4

    def test_get_root_compartment_name_resolves_dynamically_without_hardcoding(self, tmp_path: Path) -> None:
        client = oci_mgr.OciCliClient(config_file=tmp_path / "cfg")
        client.env_status = oci_mgr.OciEnvironmentStatus(tenancy_ocid="ocid1.tenancy.oc1..mock")
        with patch.object(client, "run_json", return_value={"data": {"name": "acme-cloud"}}) as mock_run:
            assert client.get_root_compartment_name() == "acme-cloud"
            # Second call hits in-memory cache without re-querying OCI
            assert client.get_root_compartment_name() == "acme-cloud"
            mock_run.assert_called_once()

        fallback_client = oci_mgr.OciCliClient(config_file=tmp_path / "cfg")
        fallback_client.env_status = oci_mgr.OciEnvironmentStatus(tenancy_ocid="ocid1.tenancy.oc1..mock")
        with patch.object(fallback_client, "run_json", side_effect=oci_mgr.OciPermanentApiError([], 1, "NotAuthorized")):
            assert fallback_client.get_root_compartment_name() == "root"

    def test_audit_session_cache_reuses_and_invalidates_cleanly(self, tmp_path: Path) -> None:
        client = oci_mgr.OciCliClient(config_file=tmp_path / "cfg")
        with patch.object(client, "collect_full_tenancy_audit", return_value={"ok": 1}) as mock_collect:
            first = client.get_cached_audit(months=1)
            second = client.get_cached_audit(months=1)
            assert first == second == {"ok": 1}
            assert mock_collect.call_count == 1

            client.invalidate_audit_cache()
            client.get_cached_audit(months=1)
            assert mock_collect.call_count == 2


class TestShapeLaunchStrategy:
    """Verify Flexible vs Fixed launch strategies and preserved boot-volume migration."""

    def test_flexible_shape_emits_shape_config(self, tmp_path: Path) -> None:
        meta = {
            "shape": "VM.Standard.A1.Flex",
            "is-flexible": True,
            "ocpu-options": {"min": 1.0, "max": 80.0},
            "memory-options": {"default-per-ocpu-in-g-bs": 6.0},
        }
        strat = oci_mgr.create_shape_strategy(meta)
        assert isinstance(strat, oci_mgr.FlexibleShapeLaunchStrategy)
        cfg_file = tmp_path / "shape_config.json"
        args, payload = strat.build_launch_args(
            compartment_id="ocid1.comp",
            availability_domain="AD-1",
            display_name="arm-a1-oracle",
            subnet_id="ocid1.sub",
            pv_encryption=True,
            image_id="ocid1.img",
            ocpus=2.0,
            memory_gb=12.0,
            shape_config_file=cfg_file,
        )
        assert payload == {"ocpus": 2.0, "memoryInGBs": 12.0}
        assert "--shape-config" in args
        assert "--image-id" in args

    def test_fixed_shape_omits_shape_config_and_source_bv_omits_image(self) -> None:
        meta = {"shape": "VM.Standard.E2.1.Micro", "is-flexible": False}
        strat = oci_mgr.create_shape_strategy(meta)
        assert isinstance(strat, oci_mgr.FixedShapeLaunchStrategy)
        args, payload = strat.build_launch_args(
            compartment_id="ocid1.comp",
            availability_domain="AD-1",
            display_name="amd-e2-oracle",
            subnet_id="ocid1.sub",
            pv_encryption=True,
            source_boot_volume_id="ocid1.bootvolume.oc1..bv1",
            image_id="ocid1.img",
            boot_gb=50,
        )
        assert payload is None
        assert "--shape-config" not in args
        assert "--source-boot-volume-id" in args
        assert "--image-id" not in args
        assert "--boot-volume-size-in-gbs" not in args


# =============================================================================
# 4. LOCAL CREDENTIAL STORE REPOSITORY TESTS
# =============================================================================


class TestLocalCredentialStore:
    """Verify ehub.py-compatible key naming, bidirectional sync, and rollback cleanup."""

    def test_format_vm_key_stem_public_and_private_only(self) -> None:
        s = oci_mgr.LocalCredentialStore
        assert (
            s.format_vm_key_stem(shape_name="VM.Standard.E2.1.Micro", os_family="Oracle Linux", public_ip="192.0.2.10")
            == "vm-oci-amd-e2-opc@192.0.2.10"
        )
        assert (
            s.format_vm_key_stem(
                shape_name="VM.Standard.A1.Flex", os_family="Canonical Ubuntu", public_ip="198.51.100.20"
            )
            == "vm-oci-arm-a1-ubuntu@198.51.100.20"
        )
        private_stem = s.format_vm_key_stem(shape_name="VM.Standard.E2.1.Micro", os_family="Oracle Linux", public_ip=None)
        assert private_stem == "vm-oci-amd-e2-opc"
        assert "@pending" not in private_stem
        assert "oracle" not in private_stem

    def test_audit_ssh_keys_bidirectional_scope_and_missing_vms(self, tmp_path: Path) -> None:
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        (ssh_dir / "vm-oci-amd-e2-opc@192.0.2.10.key").write_text("PRIV", encoding="utf-8")
        (ssh_dir / "vm-oci-amd-e2-opc@192.0.2.10.pub").write_text("ssh-rsa AAA", encoding="utf-8")
        (ssh_dir / "vm-oci-amd-e2-ubuntu@192.0.2.99.key").write_text("PRIV", encoding="utf-8")
        (ssh_dir / "external-app.pem").write_text("PRIV", encoding="utf-8")

        store = oci_mgr.LocalCredentialStore(ssh_dir=ssh_dir, oci_dir=tmp_path / ".oci")
        live_vms = [
            _sample_instance(inst_id="i1", name="amd-e2-oracle", public_ip="192.0.2.10"),
            _sample_instance(inst_id="i2", name="arm-a1-ubuntu", public_ip="198.51.100.20", image_name="Canonical-Ubuntu-24.04"),
        ]
        records, missing = store.audit_ssh_keys(live_vms)
        by_name = {r.private_path.name: r for r in records}

        assert by_name["vm-oci-amd-e2-opc@192.0.2.10.key"].scope == "OCI Managed (vm-oci-*)"
        assert by_name["vm-oci-amd-e2-opc@192.0.2.10.key"].has_pub is True
        assert by_name["vm-oci-amd-e2-opc@192.0.2.10.key"].sync_status == "SYNCED (amd-e2-oracle)"

        assert by_name["vm-oci-amd-e2-ubuntu@192.0.2.99.key"].sync_status == "ORPHAN (no active VM IP)"
        assert by_name["vm-oci-amd-e2-ubuntu@192.0.2.99.key"].has_pub is False

        assert by_name["external-app.pem"].scope == "External / Other"
        assert by_name["external-app.pem"].sync_status == "External"
        assert by_name["external-app.pem"].has_pub is False

        assert [vm.display_name for vm in missing] == ["arm-a1-ubuntu"]

    def test_rename_archive_and_combined_authorized_keys(self, tmp_path: Path) -> None:
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir()
        k1 = ssh_dir / "vm-oci-amd-e2-opc@192.0.2.10.key"
        p1 = ssh_dir / "vm-oci-amd-e2-opc@192.0.2.10.pub"
        backup_pub = tmp_path / "backup.pub"
        k1.write_text("PRIV", encoding="utf-8")
        p1.write_text("ssh-rsa PRIMARY\n", encoding="utf-8")
        backup_pub.write_text("ssh-rsa BACKUP\n", encoding="utf-8")

        store = oci_mgr.LocalCredentialStore(ssh_dir=ssh_dir, oci_dir=tmp_path / ".oci")
        combined = store.write_combined_authorized_keys(p1, backup_pub, tmp_path)
        assert combined.read_text(encoding="utf-8").splitlines() == ["ssh-rsa PRIMARY", "ssh-rsa BACKUP"]

        renamed = store.rename_vm_keys_for_ip("192.0.2.10", "203.0.113.55")
        assert len(renamed) == 2
        assert (ssh_dir / "vm-oci-amd-e2-opc@203.0.113.55.key").is_file()
        assert (ssh_dir / "vm-oci-amd-e2-opc@203.0.113.55.pub").is_file()

        arch = store.archive_files([ssh_dir / "vm-oci-amd-e2-opc@203.0.113.55.key"], ssh_dir)
        assert (arch / "vm-oci-amd-e2-opc@203.0.113.55.key").is_file()
        assert not (ssh_dir / "vm-oci-amd-e2-opc@203.0.113.55.key").exists()


# =============================================================================
# 5. OCI CLI FACADE, ERROR CLASSIFIER, AND ROLLBACK TESTS
# =============================================================================


class TestOciCliClientAndErrors:
    """Verify INI interpolation safety, token auth, calendar math, and error classification."""

    def test_diagnose_handles_percent_values_security_token_and_region_override(self, tmp_path: Path) -> None:
        key_file = tmp_path / "key.pem"
        tok_file = tmp_path / "token"
        key_file.write_text("KEY", encoding="utf-8")
        tok_file.write_text("JWT", encoding="utf-8")
        cfg = tmp_path / "config"
        cfg.write_text(
            "[SEC]\n"
            f"key_file={key_file}\n"
            f"security_token_file={tok_file}\n"
            "pass_phrase=100%raw%value\n",
            encoding="utf-8",
        )
        fake_bin = tmp_path / "oci.exe"
        fake_bin.write_text("", encoding="utf-8")

        client = oci_mgr.OciCliClient(config_file=cfg, profile="SEC", region_override="us-ashburn-1")
        with (
            patch.object(oci_mgr.OciCliClient, "resolve_oci_binary", return_value=fake_bin),
            patch.object(oci_mgr.subprocess, "run", return_value=MagicMock(returncode=0, stdout="3.96.3\n")),
        ):
            status = client.diagnose(check_live_auth=False)
        assert status.config_exists is True
        assert status.profile_exists is True
        assert status.is_security_token is True
        assert status.region == "us-ashburn-1"
        assert status.errors == []
        cmd = client._base_cmd()
        assert "--auth" in cmd and "security_token" in cmd
        assert "--region" in cmd and "us-ashburn-1" in cmd

    def test_subtract_calendar_months_crosses_year_and_leap_boundaries(self) -> None:
        dt = datetime.datetime(2026, 1, 15, 12, 0, tzinfo=datetime.timezone.utc)
        assert oci_mgr.subtract_calendar_months(dt, 1) == datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        assert oci_mgr.subtract_calendar_months(dt, 3) == datetime.datetime(2025, 11, 1, tzinfo=datetime.timezone.utc)
        assert oci_mgr.subtract_calendar_months(dt, 14) == datetime.datetime(2024, 12, 1, tzinfo=datetime.timezone.utc)

    def test_classify_oci_error_distinguishes_transient_and_permanent(self) -> None:
        err_cap = oci_mgr.classify_oci_error(["compute"], 1, '{"code": "InternalError", "message": "Out of host capacity."}')
        assert isinstance(err_cap, oci_mgr.OciTransientCapacityError)

        err_429 = oci_mgr.classify_oci_error(["compute"], 1, '{"status": 429, "code": "TooManyRequests"}')
        assert isinstance(err_429, oci_mgr.OciTransientCapacityError)

        err_perm = oci_mgr.classify_oci_error(["compute"], 1, '{"status": 404, "code": "NotAuthorizedOrNotFound"}')
        assert isinstance(err_perm, oci_mgr.OciPermanentApiError)

    def test_launch_vm_aborts_retry_on_permanent_error_and_cleans_temp_key(self, tmp_path: Path) -> None:
        store = oci_mgr.LocalCredentialStore(ssh_dir=tmp_path / ".ssh", oci_dir=tmp_path / ".oci")
        temp_dir = tmp_path / "oci_ssh_gen_mock"
        temp_dir.mkdir()
        temp_priv = temp_dir / "pending.key"
        temp_pub = temp_dir / "pending.key.pub"
        temp_priv.write_text("PRIV", encoding="utf-8")
        temp_pub.write_text("ssh-rsa MOCK\n", encoding="utf-8")

        client = MagicMock()
        client.run_json.side_effect = oci_mgr.OciPermanentApiError([], 1, "NotAuthorizedOrNotFound")
        presenter, _, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=store,
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(yes=True, dry_run=False),
        )
        plan = oci_mgr.VmLaunchPlan(
            display_name="arm-a1-oracle",
            compartment_id="ocid1.comp",
            availability_domain="AD-1",
            subnet_id="ocid1.sub",
            vcn_name="vcn-prod",
            shape="VM.Standard.A1.Flex",
            shape_meta={"shape": "VM.Standard.A1.Flex", "is-flexible": True},
            ocpus=2.0,
            memory_gb=12.0,
            boot_gb=None,
            image_id="ocid1.img",
            image_name="Oracle-Linux-9",
            os_family="Oracle Linux",
            ssh_user="opc",
            ssh_pub_key=None,
            generate_new_key=True,
            secondary_pub_key=None,
            pv_encryption=True,
            assign_public_ip=True,
            retry_capacity=True,
            candidate_ads=("AD-1", "AD-2"),
        )
        with patch.object(store, "generate_temp_ssh_keypair", return_value=(temp_priv, temp_pub)):
            with pytest.raises(oci_mgr.OciPermanentApiError):
                oci_mgr.LaunchVmCommand().apply_cloud(ctx, plan)
        assert client.run_json.call_count == 1
        assert not temp_dir.exists()

    def test_terminate_instance_uses_work_request_wait_states(self, tmp_path: Path) -> None:
        client = oci_mgr.OciCliClient(config_file=tmp_path / "cfg")
        with patch.object(client, "run_json", return_value={"data": {"status": "SUCCEEDED"}}) as mock_run:
            client.terminate_instance("ocid1.instance.oc1..mock1", preserve_boot_volume=False)
        args = mock_run.call_args.args[0]
        assert args[:3] == ["compute", "instance", "terminate"]
        assert "--preserve-boot-volume" in args and args[args.index("--preserve-boot-volume") + 1] == "false"
        assert "SUCCEEDED" in args
        assert "FAILED" in args
        assert "TERMINATED" not in args

        with patch.object(client, "run_json", return_value={"data": {"status": "FAILED"}}):
            with pytest.raises(oci_mgr.OciPermanentApiError, match="FAILED"):
                client.terminate_instance("ocid1.instance.oc1..mock1", preserve_boot_volume=True)

    def test_delete_vm_command_delegates_to_terminate_instance(self) -> None:
        inst = _sample_instance()
        client = MagicMock()
        presenter, _, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(yes=True, dry_run=False),
        )
        res = oci_mgr.DeleteVmCommand().apply_cloud(
            ctx,
            {"instance": inst, "preserve": False, "audit": {}, "all_instances": [inst]},
        )
        client.terminate_instance.assert_called_once_with(inst.id, preserve_boot_volume=False)
        assert res["terminated_ips"] == inst.public_ips


# =============================================================================
# 6. PRESENTER, BILLING ALIGNMENT, JSON PURITY, AND COMMAND WORKFLOWS
# =============================================================================


class TestPresenterAndCommands:
    """Verify compact billing units, JSON purity, Bastion work-request parsing, and menus."""

    def test_unit_formatter_and_billing_table_alignment_at_100_cols(self) -> None:
        assert oci_mgr.UnitFormatter.compact("OCPU Per Hour") == "OCPU-hr"
        assert oci_mgr.UnitFormatter.compact("Gigabyte Per Hour") == "GB-hr"
        assert oci_mgr.UnitFormatter.compact("GB Months") == "GB-mo"
        assert oci_mgr.UnitFormatter.compact("Million Datapoints") == "M-pts"
        assert oci_mgr.UnitFormatter.compact("CustomUnit") == "CustomUnit"

        presenter, out_buf, _ = _make_presenter(width=100)
        audit = {
            "storage_summary": {"total_gb": 188, "free_storage_limit_gb": 200},
            "shape_usage": {},
            "quota_billing": {
                "plan_type": "PAYG",
                "total_cost": 0.0,
                "currency": "USD",
                "now_utc": "2026-12-13T04:00:00+00:00",
                "window_start": "2026-12-01T00:00:00Z",
                "window_end": "2026-12-14T00:00:00Z",
                "cost_items": [
                    {
                        "time-usage-started": "2026-12-01T00:00:00Z",
                        "sku-part-number": "B90926",
                        "sku-name": "Monitoring Service - Retrieval",
                        "computed-quantity": 0.56,
                        "unit": "Million Datapoints",
                        "computed-amount": 0.0,
                        "currency": "USD",
                    },
                    {
                        "time-usage-started": "2026-12-01T00:00:00Z",
                        "sku-part-number": "B93297",
                        "sku-name": "Standard - A1",
                        "computed-quantity": 1164.0,
                        "unit": "OCPU Per Hour",
                        "computed-amount": 0.0,
                        "currency": "USD",
                    },
                ],
            },
        }
        presenter.render_billing_skus(audit)
        rendered = out_buf.getvalue()
        assert "M-pts" in rendered
        assert "OCPU-hr" in rendered
        assert "Datapoint" not in rendered

    def test_serialize_audit_for_json_filters_sections(self) -> None:
        audit = {
            "tenancy_ocid": "ocid1.tenancy..1",
            "region": "us-ashburn-1",
            "home_region": "us-ashburn-1",
            "compartments": [],
            "availability_domains": ["AD-1"],
            "instances": [_sample_instance()],
            "networks": [],
            "volumes": [],
            "storage_summary": {"total_gb": 47},
            "shape_usage": {},
            "quota_billing": {"plan_type": "PAYG"},
            "api_keys": [{"fingerprint": "aa:bb"}],
        }
        billing_only = oci_mgr._serialize_audit_for_json(audit, "billing")
        assert set(billing_only.keys()) == {"quota_billing", "shape_usage"}
        keys_only = oci_mgr._serialize_audit_for_json(audit, "keys")
        assert set(keys_only.keys()) == {"api_keys"}

    def test_delete_apikey_json_output_is_strictly_pure(self, capsys: pytest.CaptureFixture[str]) -> None:
        client = MagicMock()
        client.user_ocid = "ocid1.user..1"
        client.active_fingerprint = "aa:bb"
        client.run_json.return_value = {"data": [{"fingerprint": "aa:bb"}]}
        presenter, out_buf, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(json_output=True, delete_fingerprint=None, yes=False),
        )
        rc = oci_mgr.DeleteApiKeyCommand().run(ctx)
        assert rc == 0
        parsed = json.loads(capsys.readouterr().out)
        assert parsed == [{"fingerprint": "aa:bb"}]
        assert "Cancelled" not in out_buf.getvalue()

    def test_vm_enroll_key_extracts_session_id_from_work_request(self, tmp_path: Path) -> None:
        store = oci_mgr.LocalCredentialStore(ssh_dir=tmp_path / ".ssh", oci_dir=tmp_path / ".oci")
        temp_dir = tmp_path / "oci_ssh_gen_bastion"
        temp_dir.mkdir()
        temp_priv = temp_dir / "pending.key"
        temp_pub = temp_dir / "pending.key.pub"
        temp_priv.write_text("PRIV", encoding="utf-8")
        temp_pub.write_text("ssh-rsa ENROLL\n", encoding="utf-8")

        client = MagicMock()
        client.list_bastions_in_compartments.return_value = [
            {
                "id": "ocid1.bastion.oc1..b1",
                "target-subnet-id": "ocid1.subnet.oc1..s1",
                "lifecycle-state": "ACTIVE",
                "client-cidr-block-allow-list": ["203.0.113.10/32"],
            }
        ]
        client.create_managed_ssh_session.return_value = {
            "data": {
                "id": "ocid1.bastionworkrequest.oc1..wr1",
                "resources": [
                    {"entity-type": "bastion-session", "identifier": "ocid1.bastionsession.oc1..sess1"}
                ],
            }
        }
        client.get_bastion_session.return_value = {
            "ssh-metadata": {"command": "ssh -i <privateKey> -o ProxyCommand='...' opc@10.0.0.10"}
        }
        presenter, _, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=store,
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(dry_run=False, yes=True),
        )
        plan = {
            "instance": _sample_instance(),
            "mode": "permanent",
            "ttl_sec": 1800,
            "client_cidr": "203.0.113.10/32",
            "plugin_state": "RUNNING",
            "ssh_user": "opc",
        }
        with patch.object(store, "generate_temp_ssh_keypair", return_value=(temp_priv, temp_pub)):
            res = oci_mgr.VmEnrollKeyCommand().apply_cloud(ctx, plan)
        assert res["session_id"] == "ocid1.bastionsession.oc1..sess1"
        client.get_bastion_session.assert_called_once_with("ocid1.bastionsession.oc1..sess1")

    def test_delete_vcn_dry_run_cascade_executes_zero_deletes(self) -> None:
        inst = _sample_instance()
        client = MagicMock()
        client.collect_full_tenancy_audit.return_value = {
            "instances": [inst],
            "networks": [
                {
                    "vcn": {"id": "ocid1.vcn.oc1..v1", "display-name": "vcn-prod", "compartment-id": "ocid1.comp"},
                    "attached_instance_count": 1,
                    "subnets": [{"subnet": {"id": "ocid1.subnet.oc1..s1", "display-name": "snet-prod"}}],
                    "local_peering_gateways": [],
                    "nsgs": [],
                    "route_tables": [],
                    "security_lists": [],
                    "internet_gateways": [],
                    "nat_gateways": [],
                    "service_gateways": [],
                }
            ],
        }
        client.list_bastions_in_compartments.return_value = []
        presenter, out_buf, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(
                vcn_id="ocid1.vcn.oc1..v1",
                cascade=True,
                migrate_to_subnet_id=None,
                preserve_boot_volume=False,
                dry_run=True,
                yes=False,
            ),
        )
        rc = oci_mgr.DeleteVcnCommand().run(ctx)
        assert rc == 0
        assert "[DRY-RUN]" in out_buf.getvalue()
        client.run_json.assert_not_called()

    def test_run_interactive_menu_rejects_non_tty_cleanly(self) -> None:
        presenter, out_buf, _ = _make_presenter()
        rc = oci_mgr.run_interactive_menu(
            client=MagicMock(),
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            registry=oci_mgr.build_registry(),
        )
        assert rc == 2
        assert "Interactive Terminal Required" in out_buf.getvalue()

    def test_render_compute_instances_displays_ad_and_fd_domains(self) -> None:
        presenter, out_buf, _ = _make_presenter(width=115)
        inst = oci_mgr.ComputeInstance(
            id="ocid1.instance.oc1..mock1",
            display_name="arm-a1-ubuntu",
            state="RUNNING",
            shape="VM.Standard.A1.Flex",
            ocpus=2.0,
            memory_gb=12.0,
            availability_domain="dPFL:US-ASHBURN-AD-3",
            fault_domain="FAULT-DOMAIN-2",
            compartment_id="ocid1.comp",
            public_ips=("198.51.100.20",),
            private_ips=("10.1.0.20",),
            vcn_names=("vcn-nonprod",),
            subnet_names=("snet-nonprod",),
            image_name="Canonical-Ubuntu-24.04",
            boot_volume_gb=47,
        )
        presenter.render_compute_instances({"instances": [inst]})
        rendered = out_buf.getvalue()
        assert "State & Domain" in rendered
        assert "US-ASHBURN-AD-3" in rendered
        assert "FD-2" in rendered

    def test_launch_vm_falls_through_next_ad_on_ad_scoped_limit_exceeded(self, tmp_path: Path) -> None:
        store = oci_mgr.LocalCredentialStore(ssh_dir=tmp_path / ".ssh", oci_dir=tmp_path / ".oci")
        temp_dir = tmp_path / "oci_ssh_gen_fallover"
        temp_dir.mkdir()
        temp_priv = temp_dir / "pending.key"
        temp_pub = temp_dir / "pending.key.pub"
        temp_priv.write_text("PRIV", encoding="utf-8")
        temp_pub.write_text("ssh-rsa MOCK\n", encoding="utf-8")

        client = MagicMock()
        client.run_json.side_effect = [
            oci_mgr.OciPermanentApiError([], 1, "LimitExceeded"),
            {"data": {"id": "ocid1.instance.oc1..new1", "display-name": "amd-e2-oracle", "lifecycle-state": "RUNNING"}},
            {"data": [{"public-ip": "192.0.2.44", "private-ip": "10.1.0.44"}]},
        ]
        presenter, _, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=store,
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(yes=True, dry_run=False),
        )
        plan = oci_mgr.VmLaunchPlan(
            display_name="amd-e2-oracle",
            compartment_id="ocid1.comp",
            availability_domain="dPFL:US-ASHBURN-AD-1",
            subnet_id="ocid1.sub",
            vcn_name="vcn-prod",
            shape="VM.Standard.E2.1.Micro",
            shape_meta={"shape": "VM.Standard.E2.1.Micro", "is-flexible": False},
            ocpus=None,
            memory_gb=None,
            boot_gb=None,
            image_id="ocid1.img",
            image_name="Oracle-Linux-9-Minimal",
            os_family="Oracle Linux",
            ssh_user="opc",
            ssh_pub_key=None,
            generate_new_key=True,
            secondary_pub_key=None,
            pv_encryption=True,
            assign_public_ip=True,
            candidate_ads=("dPFL:US-ASHBURN-AD-1", "dPFL:US-ASHBURN-AD-3"),
        )
        with patch.object(store, "generate_temp_ssh_keypair", return_value=(temp_priv, temp_pub)):
            res = oci_mgr.LaunchVmCommand().apply_cloud(ctx, plan)
        assert res["public_ip"] == "192.0.2.44"
        assert client.run_json.call_count == 3


# =============================================================================
# 7. SECURITY RULE PRESETS, RFC DESCRIPTIONS, AND VCN-SECRULES TESTS
# =============================================================================


class TestSecurityRulesAndPresets:
    """Verify RFC/OCI/IANA rule descriptions, least-privilege presets, and CIDR dedup."""

    def test_format_security_rule_infers_rfc_oci_and_iana_descriptions(self) -> None:
        # OCI Default Security List rules with blank description infer accurate RFC/OCI labels
        _, _, port_mtu, desc_mtu = oci_mgr.format_security_rule(
            {"protocol": "1", "source": "0.0.0.0/0", "icmp-options": {"type": 3, "code": 4}},
            "INGRESS",
        )
        assert port_mtu == "type=3, code=4"
        assert desc_mtu == "Path MTU Discovery (ICMP Fragmentation Needed) [Stateful]"

        _, _, port_unreach, desc_unreach = oci_mgr.format_security_rule(
            {"protocol": "1", "source": "10.1.0.0/16", "icmp-options": {"type": 3, "code": None}},
            "INGRESS",
        )
        assert port_unreach == "type=3, code=None"
        assert desc_unreach == "Internal VCN ICMP Destination Unreachable [Stateful]"

        _, _, _, desc_ping = oci_mgr.format_security_rule(
            {"protocol": "1", "source": "10.1.0.0/16", "icmp-options": {"type": 8, "code": 0}},
            "INGRESS",
        )
        assert desc_ping == "ICMP Ping (Echo Request) [Stateful]"

        _, _, _, desc_egr = oci_mgr.format_security_rule(
            {"protocol": "all", "destination": "0.0.0.0/0"},
            "EGRESS",
        )
        assert desc_egr == "All Outbound Traffic (Internet & VCN Egress) [Stateful]"

        # Undescribed known TCP/UDP ports infer official IANA/vendor descriptions
        _, _, _, desc_pg = oci_mgr.format_security_rule(
            {"protocol": "6", "source": "10.1.0.0/16", "tcp-options": {"destination-port-range": {"min": 5432, "max": 5432}}},
            "INGRESS",
        )
        assert desc_pg == "PostgreSQL - RDBMS (VCN Internal) [Stateful]"

        _, _, _, desc_bedrock = oci_mgr.format_security_rule(
            {"protocol": "17", "source": "0.0.0.0/0", "udp-options": {"destination-port-range": {"min": 19132, "max": 19132}}},
            "INGRESS",
        )
        assert desc_bedrock == "Minecraft Bedrock Edition - Game Server [Stateful]"

        _, _, _, desc_nethernet = oci_mgr.format_security_rule(
            {"protocol": "6", "source": "0.0.0.0/0", "tcp-options": {"destination-port-range": {"min": 19132, "max": 19132}}},
            "INGRESS",
        )
        assert desc_nethernet == "Geyser NetherNet - Bedrock TCP Signaling [Stateful]"

        # Explicit OCI cloud description is always preserved verbatim
        _, _, _, desc_explicit = oci_mgr.format_security_rule(
            {
                "protocol": "6",
                "source": "0.0.0.0/0",
                "tcp-options": {"destination-port-range": {"min": 443, "max": 443}},
                "description": "Custom Edge Proxy TLS",
            },
            "INGRESS",
        )
        assert desc_explicit == "Custom Edge Proxy TLS"

        # Unknown custom port falls back cleanly to Stateful / Stateless
        _, _, _, desc_unknown = oci_mgr.format_security_rule(
            {
                "protocol": "6",
                "source": "10.1.0.0/16",
                "tcp-options": {"destination-port-range": {"min": 49152, "max": 49152}},
                "is-stateless": True,
            },
            "INGRESS",
        )
        assert desc_unknown == "Stateless"

    def test_security_rule_presets_enforce_least_privilege_scopes(self) -> None:
        db_presets = [p for p in oci_mgr.SECURITY_RULE_PRESETS if p.category == "DB"]
        assert {p.port for p in db_presets} == {5432, 3306, 27017, 6379, 5984, 1521}
        assert all(p.default_scope is oci_mgr.RuleScopeKind.VCN_INTERNAL for p in db_presets)
        assert all(p.sensitive and p.port in oci_mgr.SENSITIVE_PUBLIC_PORTS for p in db_presets)

        for proto, port in (
            ("tcp", 443),
            ("tcp", 80),
            ("udp", 443),
            ("tcp", 25565),
            ("udp", 19132),
            ("tcp", 19132),
            ("udp", 51820),
        ):
            preset = oci_mgr.lookup_security_rule_preset(proto, port)
            assert preset is not None
            assert preset.default_scope is oci_mgr.RuleScopeKind.PUBLIC

        for port in (22, 9090):
            preset = oci_mgr.lookup_security_rule_preset("tcp", port)
            assert preset is not None
            assert preset.default_scope is oci_mgr.RuleScopeKind.WORKSTATION
            assert preset.sensitive is True

    def test_vcn_secrules_interactive_custom_and_sensitive_warning(self) -> None:
        audit_payload = {
            "networks": [
                {
                    "vcn": {"id": "ocid1.vcn.p1", "display-name": "vcn-prod", "cidr-blocks": ["10.1.0.0/16"]},
                    "nsgs": [{"id": "ocid1.nsg.p1", "display-name": "nsg-ssh-admin"}],
                    "security_lists": [
                        {"security_list": {"id": "ocid1.sl.p1", "display-name": "Default Security List for vcn-prod"}}
                    ],
                }
            ]
        }
        client = MagicMock()
        client.collect_full_tenancy_audit.return_value = audit_payload
        client.detect_workstation_public_ip.return_value = "203.0.113.50"

        # Case 1: Interactive custom rule exposing MongoDB 27017 to 0.0.0.0/0 keeps custom description + warns
        prompter_custom = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_custom.is_interactive = True
        prompter_custom.select_one.side_effect = [
            "append_rule",
            ("nsg", "ocid1.nsg.p1", "nsg-ssh-admin", "10.1.0.0/16", []),
            "tcp",
        ]
        prompter_custom.text_validated.side_effect = ["27017", "0.0.0.0/0", "Temporary MongoDB migration"]
        presenter_warn, out_warn, _ = _make_presenter()
        ctx_warn = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_custom,
            presenter=presenter_warn,
            args=argparse.Namespace(
                refresh_my_ip=False,
                nsg_id=None,
                security_list_id=None,
                port=None,
                protocol="tcp",
                source=None,
                description="",
            ),
        )
        plan_mongo = oci_mgr.VcnFirewallCommand().resolve_inputs(ctx_warn)
        assert plan_mongo["port"] == 27017
        assert plan_mongo["source"] == "0.0.0.0/0"
        assert plan_mongo["description"] == "Temporary MongoDB migration"
        assert "Scope Advisory" in out_warn.getvalue()
        assert "Security Scope Notice" in out_warn.getvalue()

        # Case 2: Headless CLI omits --description and receives official preset label automatically
        presenter_hl, out_hl, _ = _make_presenter()
        ctx_hl = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_hl,
            args=argparse.Namespace(
                refresh_my_ip=False,
                nsg_id="ocid1.nsg.p1",
                security_list_id=None,
                port=27017,
                protocol="tcp",
                source="10.1.0.0/16",
                description="",
            ),
        )
        plan_hl = oci_mgr.VcnFirewallCommand().resolve_inputs(ctx_hl)
        assert plan_hl["description"] == "MongoDB - Document NoSQL (VCN Internal)"
        assert "Security Scope Notice" not in out_hl.getvalue()

    def test_create_vcn_deduplicates_ssh_cidrs_and_enriches_default_sl(self) -> None:
        captured_payloads: List[Dict[str, Any]] = []
        client = MagicMock()
        client.ensure_compartment.return_value = oci_mgr.CompartmentRef(id="ocid1.comp.prod", name="cmp-prod")
        client.run_json.side_effect = [
            {"data": {"id": "ocid1.igw.p1"}},
            {
                "data": {
                    "ingress-security-rules": [
                        {"protocol": "6", "source": "0.0.0.0/0", "tcp-options": {"destination-port-range": {"min": 22, "max": 22}}},
                        {"protocol": "1", "source": "0.0.0.0/0", "icmp-options": {"type": 3, "code": 4}},
                        {"protocol": "1", "source": "10.1.0.0/16", "icmp-options": {"type": 3, "code": None}},
                    ],
                    "egress-security-rules": [{"protocol": "all", "destination": "0.0.0.0/0"}],
                }
            },
            {"data": {"id": "ocid1.nsg.p1"}},
            {"data": {"id": "ocid1.subnet.p1"}},
        ]

        def _fake_temp(_builder: Any, files_payload: Dict[str, Any]) -> Dict[str, Any]:
            captured_payloads.append(files_payload)
            if "cidrs" in files_payload:
                return {
                    "data": {
                        "id": "ocid1.vcn.p1",
                        "default-route-table-id": "ocid1.rt.p1",
                        "default-security-list-id": "ocid1.sl.p1",
                    }
                }
            return {"data": {}}

        client.run_json_with_temp_files.side_effect = _fake_temp
        presenter, _, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter,
            args=argparse.Namespace(yes=True, dry_run=False),
        )
        plan = {
            "vcn_name": "vcn-prod",
            "cidr": "10.1.0.0/16",
            "subnet_name": "snet-prod",
            "subnet_cidr": "10.1.0.0/24",
            "dns_label": "vcnprod",
            "compartment_id": None,
            "compartment_name": "cmp-prod",
            "use_root": False,
            "ssh_cidr": "203.0.113.50/32",
            "private_subnet": False,
        }
        oci_mgr.CreateVcnCommand().apply_cloud(ctx, plan)

        # Default Security List payload strips 0.0.0.0/0 TCP 22 and enriches remaining RFC baseline descriptions
        sl_payload = next(p for p in captured_payloads if "ing" in p and "egr" in p)
        assert len(sl_payload["ing"]) == 2
        assert sl_payload["ing"][0]["description"] == "Path MTU Discovery (ICMP Fragmentation Needed)"
        assert sl_payload["ing"][1]["description"] == "Internal VCN ICMP Destination Unreachable"
        assert sl_payload["egr"][0]["description"] == "All Outbound Traffic (Internet & VCN Egress)"

        # nsg-ssh-admin payload deduplicates CIDRs cleanly and references vcn-secrules
        nsg_payload = next(p for p in captured_payloads if "rules" in p and any("Workstation SSH" in r.get("description", "") for r in p["rules"]))
        nsg_sources = [r["source"] for r in nsg_payload["rules"]]
        assert nsg_sources == ["203.0.113.50/32", "10.1.0.0/16", "10.0.0.0/16"]
        assert nsg_payload["rules"][0]["description"] == "Workstation SSH access (managed by vcn-secrules)"
        assert nsg_payload["rules"][1]["description"] == "VCN-internal SSH (10.1.0.0/16)"
        assert nsg_payload["rules"][2]["description"] == "Peered VCN SSH (10.0.0.0/16)"

    def test_match_existing_ingress_rule_exact_supernet_and_egress(self) -> None:
        rules = [
            {"direction": "INGRESS", "protocol": "6", "source": TEST_WORKSTATION_CIDR, "tcp-options": {"destination-port-range": {"min": 22, "max": 22}}},
            {"direction": "INGRESS", "protocol": "6", "source": "0.0.0.0/0", "tcp-options": {"destination-port-range": {"min": 443, "max": 443}}},
            {"direction": "INGRESS", "protocol": "6", "source": "10.1.0.0/16", "tcp-options": {"destination-port-range": {"min": 8000, "max": 8100}}},
            {"direction": "EGRESS", "protocol": "all", "destination": "0.0.0.0/0"},
            {"direction": "INGRESS", "protocol": "6", "source": "ocid1.nsg.other", "source-type": "NETWORK_SECURITY_GROUP", "tcp-options": {"destination-port-range": {"min": 5432, "max": 5432}}},
        ]
        assert oci_mgr.match_existing_ingress_rule(rules, protocol="tcp", port=22, source_cidr=TEST_WORKSTATION_CIDR) == (
            "exact",
            TEST_WORKSTATION_CIDR,
        )
        assert oci_mgr.match_existing_ingress_rule(rules, protocol="tcp", port=443, source_cidr=TEST_WORKSTATION_CIDR) == (
            "covered",
            "0.0.0.0/0",
        )
        assert (
            oci_mgr.match_existing_ingress_rule(
                rules, protocol="tcp", port=443, source_cidr=TEST_WORKSTATION_CIDR, allow_supernet=False
            )
            is None
        )
        assert oci_mgr.match_existing_ingress_rule(rules, protocol="tcp", port=8080, source_cidr="10.1.0.0/16") == (
            "exact",
            "10.1.0.0/16",
        )
        assert oci_mgr.match_existing_ingress_rule(rules, protocol="tcp", port=5432, source_cidr="10.1.0.0/16") is None

    def test_evaluate_workstation_ssh_sync_synced_drifted_and_missing(self) -> None:
        nsg_prod = {"id": "ocid1.nsg.p1", "display-name": "nsg-ssh-admin"}
        nsg_nonprod = {"id": "ocid1.nsg.np1", "display-name": "nsg-ssh-admin"}
        rules_map = {
            "ocid1.nsg.p1": [
                {
                    "direction": "INGRESS",
                    "protocol": "6",
                    "source": TEST_WORKSTATION_CIDR,
                    "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                    "description": "Workstation SSH access (managed by vcn-secrules)",
                }
            ],
            "ocid1.nsg.np1": [
                {
                    "direction": "INGRESS",
                    "protocol": "6",
                    "source": "198.51.100.7/32",
                    "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                    "description": "Workstation SSH access (managed by vcn-secrules)",
                }
            ],
        }

        synced = oci_mgr.evaluate_workstation_ssh_sync([("vcn-prod", nsg_prod)], rules_map, TEST_WORKSTATION_CIDR)
        assert synced["is_synced"] is True
        assert synced["drifted_nsgs"] == []

        rotated = oci_mgr.evaluate_workstation_ssh_sync([("vcn-prod", nsg_prod)], rules_map, TEST_ROTATED_CIDR)
        assert rotated["is_synced"] is False
        assert rotated["drifted_nsgs"] == [("vcn-prod", nsg_prod, [TEST_WORKSTATION_CIDR])]

        partial = oci_mgr.evaluate_workstation_ssh_sync(
            [("vcn-prod", nsg_prod), ("vcn-nonprod", nsg_nonprod)], rules_map, TEST_WORKSTATION_CIDR
        )
        assert partial["is_synced"] is False
        assert len(partial["synced_nsgs"]) == 1
        assert [x[0] for x in partial["drifted_nsgs"]] == ["vcn-nonprod"]

    def test_vcn_secrules_scope_framed_declarative_toggle_and_create_nsg(self) -> None:
        # 1. Verify scope classification and preset eligibility across Security List and role-based NSGs
        assert oci_mgr.classify_security_target_scope("sl", "Default Security List for vcn-prod") is oci_mgr.SecurityTargetScope.SUBNET_BASELINE
        assert oci_mgr.classify_security_target_scope("nsg", "nsg-ssh-admin") is oci_mgr.SecurityTargetScope.NSG_ADMIN
        assert oci_mgr.classify_security_target_scope("nsg", "nsg-web") is oci_mgr.SecurityTargetScope.NSG_WEB
        assert oci_mgr.classify_security_target_scope("nsg", "nsg-db") is oci_mgr.SecurityTargetScope.NSG_DB
        assert oci_mgr.classify_security_target_scope("nsg", "nsg-game") is oci_mgr.SecurityTargetScope.NSG_GAME
        assert oci_mgr.classify_security_target_scope("nsg", "nsg-app") is oci_mgr.SecurityTargetScope.NSG_WORKLOAD

        ping_p = oci_mgr.lookup_security_rule_preset("icmp", 8)
        ssh_p = oci_mgr.lookup_security_rule_preset("tcp", 22)
        mc_p = oci_mgr.lookup_security_rule_preset("tcp", 25565)
        pg_p = oci_mgr.lookup_security_rule_preset("tcp", 5432)
        assert ping_p and ssh_p and mc_p and pg_p
        assert oci_mgr.evaluate_preset_scope_eligibility(ping_p, oci_mgr.SecurityTargetScope.SUBNET_BASELINE) is None
        assert oci_mgr.evaluate_preset_scope_eligibility(mc_p, oci_mgr.SecurityTargetScope.SUBNET_BASELINE) is not None
        assert oci_mgr.evaluate_preset_scope_eligibility(ssh_p, oci_mgr.SecurityTargetScope.NSG_ADMIN) is None
        assert oci_mgr.evaluate_preset_scope_eligibility(mc_p, oci_mgr.SecurityTargetScope.NSG_ADMIN) == "use nsg-game"
        assert oci_mgr.evaluate_preset_scope_eligibility(mc_p, oci_mgr.SecurityTargetScope.NSG_GAME) is None
        assert oci_mgr.evaluate_preset_scope_eligibility(pg_p, oci_mgr.SecurityTargetScope.NSG_DB) is None
        assert oci_mgr.evaluate_preset_scope_eligibility(pg_p, oci_mgr.SecurityTargetScope.NSG_WORKLOAD) is None
        assert oci_mgr.evaluate_preset_scope_eligibility(ping_p, oci_mgr.SecurityTargetScope.NSG_WORKLOAD) is not None

        # 2. Verify declarative toggle model on nsg-ssh-admin with misplaced Minecraft + duplicate peering SSH
        nsg_rules = [
            {
                "id": "r-ssh1",
                "direction": "INGRESS",
                "protocol": "6",
                "source": TEST_WORKSTATION_CIDR,
                "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                "description": "Workstation SSH access (managed by vcn-secrules)",
            },
            {
                "id": "r-peer1",
                "direction": "INGRESS",
                "protocol": "6",
                "source": "10.0.0.0/16",
                "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                "description": "Internal VCN peering SSH (10.0.0.0/16)",
            },
            {
                "id": "r-peer2",
                "direction": "INGRESS",
                "protocol": "6",
                "source": "10.0.0.0/16",
                "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                "description": "Internal VCN peering SSH (10.0.0.0/16)",
            },
            {
                "id": "r-mc1",
                "direction": "INGRESS",
                "protocol": "6",
                "source": "0.0.0.0/0",
                "tcp-options": {"destination-port-range": {"min": 25565, "max": 25565}},
                "description": "Minecraft Java Edition - Game Server",
            },
        ]
        scope, items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=nsg_rules,
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        assert scope is oci_mgr.SecurityTargetScope.NSG_ADMIN
        by_proto_port = {(it.protocol, it.port, it.section): it for it in items if it.key.startswith("preset:")}
        assert by_proto_port[("tcp", 22, "allowed")].initially_checked is True
        assert by_proto_port[("udp", 51820, "allowed")].initially_checked is False
        assert by_proto_port[("tcp", 25565, "misplaced")].initially_checked is True
        assert by_proto_port[("tcp", 25565, "misplaced")].disabled_reason is None
        assert by_proto_port[("tcp", 443, "blocked")].disabled_reason == "use nsg-web"
        existing_items = [it for it in items if it.section == "existing"]
        assert len(existing_items) == 2
        assert "[duplicate]" in existing_items[1].label

        # Untoggle misplaced Minecraft + duplicate peering rule, toggle ON WireGuard
        keep_keys = [
            it.key
            for it in items
            if it.initially_checked and it.existing_rule_id not in ("r-mc1", "r-peer2")
        ] + [by_proto_port[("udp", 51820, "allowed")].key]
        to_add, to_remove = oci_mgr.compute_declarative_rule_diff(items, keep_keys)
        assert [(x.protocol, x.port) for x in to_add] == [("udp", 51820)]
        assert {x.existing_rule_id for x in to_remove} == {"r-mc1", "r-peer2"}

        # Verify Questionary InquirerControl renders grouped checkbox cleanly with no ValueError
        cb_choices = oci_mgr._build_rule_toggle_choices("nsg-ssh-admin", scope, items)
        ic = oci_mgr.questionary.prompts.common.InquirerControl(cb_choices, use_indicator=True)
        assert ic.get_pointed_at().value == by_proto_port[("tcp", 22, "allowed")].key

        # 3. Verify Security List locks OCI required baseline, allows Ping, and lets legacy workload rules be removed
        sl_rules = [
            {"protocol": "1", "source": "0.0.0.0/0", "icmp-options": {"type": 3, "code": 4}},
            {"protocol": "1", "source": "10.1.0.0/16", "icmp-options": {"type": 3, "code": None}},
            {"protocol": "6", "source": "0.0.0.0/0", "tcp-options": {"destination-port-range": {"min": 25565, "max": 25565}}},
        ]
        sl_scope, sl_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="sl",
            target_name="Default Security List for vcn-prod",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=sl_rules,
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        assert sl_scope is oci_mgr.SecurityTargetScope.SUBNET_BASELINE
        assert len([it for it in sl_items if it.section == "locked"]) == 2
        assert all(it.disabled_reason and it.initially_checked for it in sl_items if it.section == "locked")
        assert [(it.protocol, it.port) for it in sl_items if it.section == "allowed"] == [("icmp", 8)]
        assert [(it.protocol, it.port) for it in sl_items if it.section == "misplaced"] == [("tcp", 25565)]

        # 4. End-to-end VcnFirewallCommand tests: synced IP disabled, toggle_rules NSG batch add+remove, create_nsg + VNIC attach
        audit_payload = {
            "networks": [
                {
                    "vcn": {"id": "ocid1.vcn.p1", "compartment-id": "ocid1.comp.p1", "display-name": "vcn-prod", "cidr-blocks": ["10.1.0.0/16"]},
                    "subnets": [
                        {
                            "subnet": {"id": "ocid1.sub.p1", "display-name": "snet-prod"},
                            "attached_instances": [{"id": "ocid1.inst.arm1", "display_name": "arm-a1-oracle"}],
                        }
                    ],
                    "nsgs": [{"id": "ocid1.nsg.p1", "display-name": "nsg-ssh-admin"}],
                    "nsg_rules": {"ocid1.nsg.p1": nsg_rules},
                    "security_lists": [
                        {
                            "security_list": {
                                "id": "ocid1.sl.p1",
                                "display-name": "Default Security List for vcn-prod",
                                "ingress-security-rules": sl_rules,
                            }
                        }
                    ],
                }
            ]
        }
        client = MagicMock()
        client.collect_full_tenancy_audit.return_value = audit_payload
        client.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP

        # Case A: Synced IP disables refresh option; toggle_rules removes misplaced + dup and adds WireGuard
        prompter = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter.is_interactive = True
        prompter.select_one.side_effect = [
            "toggle_rules",
            ("nsg", "ocid1.nsg.p1", "nsg-ssh-admin", "10.1.0.0/16", nsg_rules),
        ]
        prompter.select_many.return_value = keep_keys
        prompter.confirm.return_value = True
        presenter, out_buf, _ = _make_presenter()
        ctx = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter,
            presenter=presenter,
            args=argparse.Namespace(
                refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False
            ),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx) == 0
        op_call = prompter.select_one.call_args_list[0]
        assert op_call.kwargs["disabled_reasons"] == ["already synced: 1/1 NSGs", None, "no active VMs in VCNs", None, None]
        temp_payloads = [c.args[1] for c in client.run_json_with_temp_files.call_args_list]
        assert {"ids": ["r-mc1", "r-peer2"]} in temp_payloads or {"ids": ["r-peer2", "r-mc1"]} in temp_payloads
        assert any("r" in p and p["r"][0]["udpOptions"]["destinationPortRange"]["min"] == 51820 for p in temp_payloads)

        # Case B: Create workload NSG (nsg-game) + add Minecraft ports + attach to arm-a1-oracle preserving nsg-ssh-admin
        client_c = MagicMock()
        client_c.collect_full_tenancy_audit.return_value = audit_payload
        client_c.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        client_c.run_json.side_effect = [
            {"data": {"id": "ocid1.nsg.game1"}},
            {"data": [{"id": "ocid1.vnic.arm1", "is-primary": True, "nsg-ids": ["ocid1.nsg.p1"]}]},
        ]
        _, game_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-game",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=[],
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        game_keys = [it.key for it in game_items if it.section == "allowed"]
        assert len(game_keys) == 3

        prompter_c = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_c.is_interactive = True
        prompter_c.select_one.side_effect = ["create_nsg", audit_payload["networks"][0], "nsg-game"]
        prompter_c.select_many.side_effect = [[("ocid1.inst.arm1", "arm-a1-oracle")], game_keys]
        prompter_c.confirm.return_value = True
        presenter_c, _, _ = _make_presenter()
        ctx_c = oci_mgr.CommandContext(
            client=client_c,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_c,
            presenter=presenter_c,
            args=argparse.Namespace(
                refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False
            ),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_c) == 0
        c_payloads = [c.args[1] for c in client_c.run_json_with_temp_files.call_args_list]
        assert any("r" in p and len(p["r"]) == 3 for p in c_payloads)
        assert {"ids": ["ocid1.nsg.p1", "ocid1.nsg.game1"]} in c_payloads

        # Case C: Rotated IP re-enables refresh option with old -> new diff label
        client.detect_workstation_public_ip.return_value = TEST_ROTATED_IP
        prompter_rot = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_rot.is_interactive = True
        prompter_rot.select_one.return_value = "refresh_ip"
        prompter_rot.text_validated.return_value = TEST_ROTATED_CIDR
        ctx_rot = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_rot,
            presenter=presenter,
            args=argparse.Namespace(
                refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description=""
            ),
        )
        plan_rot = oci_mgr.VcnFirewallCommand().resolve_inputs(ctx_rot)
        assert plan_rot["mode"] == "refresh_ip"
        assert plan_rot["new_cidr"] == TEST_ROTATED_CIDR
        rot_op_call = prompter_rot.select_one.call_args_list[0]
        assert rot_op_call.kwargs["disabled_reasons"] == [None, None, "no active VMs in VCNs", None, None]
        assert f"{TEST_WORKSTATION_CIDR} -> {TEST_ROTATED_CIDR}" in rot_op_call.args[1][0][0]

        # Case D: Headless --refresh-my-ip synced and headless duplicate ingress exit 0 with zero writes
        client_h = MagicMock()
        client_h.collect_full_tenancy_audit.return_value = audit_payload
        client_h.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        presenter_noop, out_noop, _ = _make_presenter()
        ctx_noop_ip = oci_mgr.CommandContext(
            client=client_h,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_noop,
            args=argparse.Namespace(
                refresh_my_ip=True, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=True
            ),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_noop_ip) == 0
        assert f"already synced to {TEST_WORKSTATION_CIDR}" in out_noop.getvalue()
        client_h.run_json_with_temp_files.assert_not_called()

        presenter_dup, out_dup, _ = _make_presenter()
        ctx_noop_dup = oci_mgr.CommandContext(
            client=client_h,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_dup,
            args=argparse.Namespace(
                refresh_my_ip=False, nsg_id="ocid1.nsg.p1", security_list_id=None, port=25565, protocol="tcp", source="0.0.0.0/0", description="", dry_run=False, yes=True
            ),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_noop_dup) == 0
        assert "already exists on nsg-ssh-admin" in out_dup.getvalue()
        client_h.run_json_with_temp_files.assert_not_called()

        # Case E: Security List toggle_rules removes legacy TCP 25565, adds ICMP Ping (type=8), keeps locked baseline
        client_sl = MagicMock()
        client_sl.collect_full_tenancy_audit.return_value = audit_payload
        client_sl.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        client_sl.run_json.return_value = {
            "data": {
                "ingress-security-rules": sl_rules,
                "egress-security-rules": [{"protocol": "all", "destination": "0.0.0.0/0"}],
            }
        }
        ping_key = next(it.key for it in sl_items if it.protocol == "icmp" and it.port == 8)
        prompter_sl = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_sl.is_interactive = True
        prompter_sl.select_one.side_effect = [
            "toggle_rules",
            ("sl", "ocid1.sl.p1", "Default Security List for vcn-prod", "10.1.0.0/16", sl_rules),
        ]
        # Untoggle legacy TCP 25565 (omit its key), toggle ON ICMP Ping (include ping_key)
        prompter_sl.select_many.return_value = [ping_key]
        prompter_sl.confirm.return_value = True
        presenter_sl, _, _ = _make_presenter()
        ctx_sl = oci_mgr.CommandContext(
            client=client_sl,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_sl,
            presenter=presenter_sl,
            args=argparse.Namespace(
                refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False
            ),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_sl) == 0
        sl_payload = client_sl.run_json_with_temp_files.call_args.args[1]
        assert len(sl_payload["ing"]) == 3
        assert [r["protocol"] for r in sl_payload["ing"]] == ["1", "1", "1"]
        assert sl_payload["ing"][2]["icmpOptions"] == {"type": 8, "code": 0}

    def test_lpg_peered_cidr_extraction_toggle_sections_and_advisories(self) -> None:
        net_prod = {
            "vcn": {"id": "ocid1.vcn.prod", "display-name": "vcn-prod", "cidr-blocks": ["10.1.0.0/16"]},
            "local_peering_gateways": [
                {
                    "id": "ocid1.lpg.p1",
                    "display-name": "lpg-to-vcn-nonprod",
                    "peering-status": "PEERED",
                    "peer-id": "ocid1.lpg.np1",
                    "peer-advertised-cidr": "10.0.0.0/16",
                    "peer-advertised-cidr-details": ["10.0.0.0/16"],
                },
                {
                    "id": "ocid1.lpg.p2",
                    "display-name": "lpg-unpeered",
                    "peering-status": "NEW",
                    "peer-advertised-cidr": None,
                },
            ],
            "nsgs": [{"id": "ocid1.nsg.db", "display-name": "nsg-db"}],
            "nsg_rules": {"ocid1.nsg.db": []},
            "security_lists": [],
        }
        net_nonprod = {
            "vcn": {"id": "ocid1.vcn.nonprod", "display-name": "vcn-nonprod", "cidr-blocks": ["10.0.0.0/16"]},
            "local_peering_gateways": [
                {
                    "id": "ocid1.lpg.np1",
                    "display-name": "lpg-to-vcn-prod",
                    "peering-status": "PEERED",
                    "peer-id": "ocid1.lpg.p1",
                    "peer-advertised-cidr": "10.1.0.0/16",
                }
            ],
            "nsgs": [],
            "security_lists": [],
        }
        net_unpeered = {
            "vcn": {"id": "ocid1.vcn.other", "display-name": "vcn-sandbox", "cidr-blocks": ["10.2.0.0/16"]},
            "local_peering_gateways": [],
            "nsgs": [],
            "security_lists": [],
        }
        all_nets = [net_prod, net_nonprod, net_unpeered]

        # 1. Extract only PEERED LPG CIDRs and resolve peer VCN display name cleanly
        peered = oci_mgr.extract_peered_vcn_cidrs(net_prod, all_nets)
        assert peered == [("10.0.0.0/16", "vcn-nonprod")]

        # 2. Admin NSG binds existing peered SSH rule under lpg_peer and omits PUBLIC WireGuard from lpg_peer
        admin_rules = [
            {
                "id": "r-peer-ssh",
                "direction": "INGRESS",
                "protocol": "6",
                "source": "10.0.0.0/16",
                "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                "description": "Peered VCN SSH (10.0.0.0/16)",
            }
        ]
        _, admin_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=admin_rules,
            workstation_cidr=TEST_WORKSTATION_CIDR,
            peered_cidrs=peered,
        )
        lpg_admin = [it for it in admin_items if it.section == "lpg_peer"]
        assert [(it.port, it.source_cidr, it.initially_checked) for it in lpg_admin] == [
            (22, "10.0.0.0/16", True),
            (9090, "10.0.0.0/16", False),
            (3000, "10.0.0.0/16", False),
        ]

        # 3. Game NSG (all PUBLIC presets) emits zero redundant lpg_peer items
        _, game_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-game",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=[],
            workstation_cidr=TEST_WORKSTATION_CIDR,
            peered_cidrs=peered,
        )
        assert [it for it in game_items if it.section == "lpg_peer"] == []

        # 4. Security List emits lpg_peer ICMP Ping health check across peered VCN
        _, sl_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="sl",
            target_name="Default Security List for vcn-prod",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=[],
            workstation_cidr=TEST_WORKSTATION_CIDR,
            peered_cidrs=peered,
        )
        lpg_sl = [it for it in sl_items if it.section == "lpg_peer"]
        assert [(it.protocol, it.port, it.source_cidr) for it in lpg_sl] == [("icmp", 8, "10.0.0.0/16")]

        # 5. Opening a Prod DB port to peered vcn-nonprod triggers Environment Isolation Notice in confirm preview
        _, db_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-db",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=[],
            workstation_cidr=TEST_WORKSTATION_CIDR,
            peered_cidrs=peered,
        )
        pg_lpg = next(it for it in db_items if it.section == "lpg_peer" and it.port == 5432)
        presenter_iso, out_iso, _ = _make_presenter()
        ctx_iso = oci_mgr.CommandContext(
            client=MagicMock(),
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_iso,
            args=argparse.Namespace(dry_run=True, yes=False),
        )
        oci_mgr.VcnFirewallCommand().confirm_or_dry_run(
            ctx_iso,
            {
                "mode": "toggle_rules",
                "target_type": "nsg",
                "target_id": "ocid1.nsg.db",
                "target_label": "nsg-db",
                "target_vcn_name": "vcn-prod",
                "target_scope": oci_mgr.SecurityTargetScope.NSG_DB,
                "to_add": [pg_lpg],
                "to_remove": [],
            },
        )
        assert "Environment Isolation Notice" in out_iso.getvalue()

        # 6. Custom rule referencing an unpeered VCN CIDR prints LPG Peering Notice
        client_un = MagicMock()
        client_un.collect_full_tenancy_audit.return_value = {"networks": all_nets}
        presenter_un, out_un, _ = _make_presenter()
        ctx_un = oci_mgr.CommandContext(
            client=client_un,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_un,
            args=argparse.Namespace(
                refresh_my_ip=False,
                nsg_id="ocid1.nsg.db",
                security_list_id=None,
                port=5432,
                protocol="tcp",
                source="10.2.0.0/16",
                description="",
            ),
        )
        oci_mgr.VcnFirewallCommand().resolve_inputs(ctx_un)
        assert "LPG Peering Notice" in out_un.getvalue()
        assert "vcn-sandbox" in out_un.getvalue()

    def test_nsg_vnic_assignment_and_audit_vnic_visibility(self) -> None:
        vnic_e2 = {
            "vnic_id": "ocid1.vnic.oc1.iad.e2primary",
            "is_primary": True,
            "display_name": "amd-e2-oracle",
            "private_ip": "10.1.0.10",
            "public_ip": TEST_VM_IP_1,
            "subnet_id": "ocid1.sub.p1",
            "subnet_name": "snet-prod",
            "nsg_ids": ["ocid1.nsg.ssh"],
            "nsg_names": ["nsg-ssh-admin"],
            "instance_id": "ocid1.inst.e2",
            "instance_name": "amd-e2-oracle",
            "instance_state": "RUNNING",
        }
        vnic_a1 = {
            "vnic_id": "ocid1.vnic.oc1.iad.a1primary",
            "is_primary": True,
            "display_name": "arm-a1-oracle",
            "private_ip": "10.1.0.50",
            "public_ip": TEST_VM_IP_2,
            "subnet_id": "ocid1.sub.p1",
            "subnet_name": "snet-prod",
            "nsg_ids": ["ocid1.nsg.ssh", "ocid1.nsg.web"],
            "nsg_names": ["nsg-ssh-admin", "nsg-web"],
            "instance_id": "ocid1.inst.a1",
            "instance_name": "arm-a1-oracle",
            "instance_state": "RUNNING",
        }
        vnic_maxed = {
            "vnic_id": "ocid1.vnic.oc1.iad.maxed",
            "is_primary": True,
            "display_name": "full-nsg-vm",
            "private_ip": "10.1.0.99",
            "public_ip": "-",
            "subnet_id": "ocid1.sub.p1",
            "subnet_name": "snet-prod",
            "nsg_ids": ["n1", "n2", "n3", "n4", "n5"],
            "nsg_names": ["n1", "n2", "n3", "n4", "n5"],
            "instance_id": "ocid1.inst.maxed",
            "instance_name": "full-nsg-vm",
            "instance_state": "RUNNING",
        }

        # 1. Pure diff helper computes exact attach/detach VNIC lists
        to_att, to_det = oci_mgr.compute_nsg_vnic_assignment_diff(
            [vnic_e2, vnic_a1], "ocid1.nsg.web", ["ocid1.vnic.oc1.iad.e2primary"]
        )
        assert [v["instance_name"] for v in to_att] == ["amd-e2-oracle"]
        assert [v["instance_name"] for v in to_det] == ["arm-a1-oracle"]

        # 2. Interactive assign_nsg attaches amd-e2-oracle and detaches arm-a1-oracle on nsg-web, disabling 5/5 VM
        nsg_web = {"id": "ocid1.nsg.web", "display-name": "nsg-web"}
        nsg_ssh = {"id": "ocid1.nsg.ssh", "display-name": "nsg-ssh-admin"}
        nsg_unused = {"id": "ocid1.nsg.unused", "display-name": "nsg-db"}
        audit_payload = {
            "networks": [
                {
                    "vcn": {"id": "ocid1.vcn.p1", "display-name": "vcn-prod", "cidr-blocks": ["10.1.0.0/16"]},
                    "attached_instance_count": 2,
                    "subnets": [
                        {
                            "subnet": {"id": "ocid1.sub.p1", "display-name": "snet-prod", "cidr-block": "10.1.0.0/24"},
                            "route_table_name": "Default Route Table for vcn-prod",
                            "security_list_names": ["Default Security List for vcn-prod"],
                            "attached_instances": [
                                {"id": "ocid1.inst.e2", "display_name": "amd-e2-oracle"},
                                {"id": "ocid1.inst.a1", "display_name": "arm-a1-oracle"},
                            ],
                        }
                    ],
                    "route_tables": [
                        {
                            "route_table": {
                                "id": "ocid1.rt.p1",
                                "display-name": "Default Route Table for vcn-prod",
                                "route-rules": [
                                    {"destination": "0.0.0.0/0", "network-entity-id": "ocid1.igw.p1", "description": "Default internet route via IGW"}
                                ],
                            },
                            "attached_subnets": ["snet-prod"],
                        }
                    ],
                    "gateway_names": {"ocid1.igw.p1": "igw-vcn-prod"},
                    "local_peering_gateways": [],
                    "security_lists": [],
                    "vnics": [vnic_e2, vnic_a1, vnic_maxed],
                    "nsgs": [nsg_web, nsg_ssh, nsg_unused],
                    "nsg_rules": {"ocid1.nsg.web": [], "ocid1.nsg.ssh": [], "ocid1.nsg.unused": []},
                    "nsg_vnics": {
                        "ocid1.nsg.web": [vnic_a1],
                        "ocid1.nsg.ssh": [vnic_e2, vnic_a1],
                        "ocid1.nsg.unused": [],
                    },
                }
            ]
        }

        client = MagicMock()
        client.collect_full_tenancy_audit.return_value = audit_payload
        client.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        client.run_json.side_effect = [
            {"data": [{"id": "ocid1.vnic.oc1.iad.e2primary", "nsg-ids": ["ocid1.nsg.ssh"]}]},
            {"data": [{"id": "ocid1.vnic.oc1.iad.a1primary", "nsg-ids": ["ocid1.nsg.ssh", "ocid1.nsg.web"]}]},
        ]
        prompter = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter.is_interactive = True
        prompter.select_one.side_effect = ["assign_nsg", ("vcn-prod", "10.1.0.0/16", nsg_web)]
        prompter.select_many.return_value = ["ocid1.vnic.oc1.iad.e2primary"]
        prompter.confirm.return_value = True
        presenter, out_buf, _ = _make_presenter(width=140)
        ctx = oci_mgr.CommandContext(
            client=client,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter,
            presenter=presenter,
            args=argparse.Namespace(
                refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False
            ),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx) == 0
        # Class 5: Detaching arm-a1-oracle from nsg-web must flip confirmation default to False (y/N)
        assert prompter.confirm.call_args.kwargs["default"] is False
        # Verify 5/5 maxed VM was marked disabled in checkbox
        vnic_cb_choices = [c for c in prompter.select_many.call_args.args[1] if isinstance(c, oci_mgr.questionary.Choice)]
        by_vnic = {c.value: c for c in vnic_cb_choices}
        assert by_vnic["ocid1.vnic.oc1.iad.a1primary"].checked is True
        assert by_vnic["ocid1.vnic.oc1.iad.e2primary"].checked is False
        assert by_vnic["ocid1.vnic.oc1.iad.maxed"].disabled == "OCI max 5/5 NSGs reached"
        # Verify exact VNIC update payloads preserved nsg-ssh-admin
        vnic_payloads = [c.args[1] for c in client.run_json_with_temp_files.call_args_list]
        assert vnic_payloads == [
            {"ids": ["ocid1.nsg.ssh", "ocid1.nsg.web"]},
            {"ids": ["ocid1.nsg.ssh"]},
        ]

        # 3. Safety warnings attached to an assign_nsg plan render in confirm preview
        presenter_ssh, out_ssh, _ = _make_presenter(width=140)
        ctx_ssh = oci_mgr.CommandContext(
            client=MagicMock(),
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_ssh,
            args=argparse.Namespace(dry_run=True, yes=False),
        )
        oci_mgr.VcnFirewallCommand().confirm_or_dry_run(
            ctx_ssh,
            {
                "mode": "assign_nsg",
                "vcn_name": "vcn-prod",
                "nsg_id": "ocid1.nsg.ssh",
                "nsg_name": "nsg-ssh-admin",
                "target_scope": oci_mgr.SecurityTargetScope.NSG_ADMIN,
                "to_attach": [],
                "to_detach": [vnic_e2],
                "safety_warnings": [
                    "Direct SSH Notice: Detaching 'amd-e2-oracle' from 'nsg-ssh-admin' removes direct workstation SSH (VCN-internal TCP 22 remains for OCI Bastion)."
                ],
                "requires_explicit_no_default": True,
            },
        )
        assert "Direct SSH Notice" in out_ssh.getvalue()

        # 4. Audit network topology renders ONE unified NSG table with rules + VNIC OCIDs (no separate NSG Rules tables)
        presenter_net, out_net, _ = _make_presenter(width=150)
        presenter_net.render_network_topology(audit_payload)
        net_txt = " ".join(out_net.getvalue().split())
        assert "Network Security Groups (3) - vcn-prod" in net_txt
        assert "Security Rules" in net_txt
        assert "Attached VMs & VNICs" in net_txt
        assert "(no NSG rules)" in net_txt
        assert "ocid1.vnic.oc1.iad.a1primary" in net_txt
        assert "(unattached - 0 VNICs)" in net_txt
        assert "Route Tables & Gateways (vcn-prod)" in net_txt
        assert "igw-vcn-prod" in net_txt
        assert "NSG Rules:" not in net_txt

        # 5. Audit compute table displays attached NSG names
        inst_with_nsgs = oci_mgr.ComputeInstance(
            id="ocid1.inst.a1",
            display_name="arm-a1-oracle",
            state="RUNNING",
            shape="VM.Standard.A1.Flex",
            ocpus=2.0,
            memory_gb=12.0,
            availability_domain="dPFL:US-ASHBURN-AD-3",
            fault_domain="FAULT-DOMAIN-1",
            compartment_id="ocid1.comp",
            vcn_names=("vcn-prod",),
            subnet_names=("snet-prod",),
            nsg_names=("nsg-ssh-admin", "nsg-web"),
        )
        presenter_inst, out_inst, _ = _make_presenter(width=140)
        presenter_inst.render_compute_instances({"instances": [inst_with_nsgs]})
        assert "NSGs: nsg-ssh-admin, nsg-web" in out_inst.getvalue()

    def test_unsafe_detachment_five_class_policy_guardrails(self) -> None:
        ws_ssh_rule = {
            "id": "r-ws-ssh",
            "direction": "INGRESS",
            "protocol": "6",
            "source": TEST_WORKSTATION_CIDR,
            "source-type": "CIDR_BLOCK",
            "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
            "description": "Workstation SSH access",
        }
        vcn_ssh_rule = {
            "id": "r-vcn-ssh",
            "direction": "INGRESS",
            "protocol": "6",
            "source": "10.1.0.0/16",
            "source-type": "CIDR_BLOCK",
            "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
            "description": "Internal VCN / OCI Bastion SSH",
        }
        legacy_any_ssh_rule = {
            "id": "r-any-ssh",
            "direction": "INGRESS",
            "protocol": "6",
            "source": "0.0.0.0/0",
            "source-type": "CIDR_BLOCK",
            "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
            "description": "Legacy blanket SSH",
        }
        sl_icmp_only = [
            {"protocol": "1", "source": "0.0.0.0/0", "icmp-options": {"type": 3, "code": 4}},
            {"protocol": "1", "source": "10.1.0.0/16", "icmp-options": {"type": 3, "code": None}},
        ]
        sl_with_legacy_ssh = [
            *sl_icmp_only,
            {"protocol": "6", "source": "0.0.0.0/0", "tcp-options": {"destination-port-range": {"min": 22, "max": 22}}},
        ]

        nsg_ssh = {"id": "ocid1.nsg.ssh", "display-name": "nsg-ssh-admin"}
        nsg_bastion = {"id": "ocid1.nsg.bastion", "display-name": "nsg-bastion-ssh"}
        nsg_app = {"id": "ocid1.nsg.app", "display-name": "nsg-app"}
        nsg_db = {"id": "ocid1.nsg.db", "display-name": "nsg-db"}

        vnic_e2 = {
            "vnic_id": "ocid1.vnic.e2",
            "is_primary": True,
            "private_ip": "10.1.0.10",
            "subnet_id": "ocid1.sub.p1",
            "nsg_ids": ["ocid1.nsg.ssh", "ocid1.nsg.app"],
            "nsg_names": ["nsg-ssh-admin", "nsg-app"],
            "instance_id": "ocid1.inst.e2",
            "instance_name": "amd-e2-oracle",
            "instance_state": "RUNNING",
        }
        vnic_a1 = {
            "vnic_id": "ocid1.vnic.a1",
            "is_primary": True,
            "private_ip": "10.1.0.50",
            "subnet_id": "ocid1.sub.p1",
            "nsg_ids": ["ocid1.nsg.ssh"],
            "nsg_names": ["nsg-ssh-admin"],
            "instance_id": "ocid1.inst.a1",
            "instance_name": "arm-a1-oracle",
            "instance_state": "RUNNING",
        }

        # 1a. Class 1 Hard Block in assign_nsg: all VMs rely solely on nsg-ssh-admin -> blocked noop, zero writes
        audit_all_locked = {
            "networks": [
                {
                    "vcn": {"id": "ocid1.vcn.p1", "display-name": "vcn-prod", "cidr-blocks": ["10.1.0.0/16"]},
                    "subnets": [
                        {"subnet": {"id": "ocid1.sub.p1", "display-name": "snet-prod", "security-list-ids": ["ocid1.sl.p1"]}}
                    ],
                    "security_lists": [
                        {"security_list": {"id": "ocid1.sl.p1", "display-name": "Default Security List", "ingress-security-rules": sl_icmp_only}}
                    ],
                    "vnics": [vnic_e2, vnic_a1],
                    "nsgs": [nsg_ssh, nsg_app],
                    "nsg_rules": {"ocid1.nsg.ssh": [ws_ssh_rule, vcn_ssh_rule], "ocid1.nsg.app": []},
                    "nsg_vnics": {"ocid1.nsg.ssh": [vnic_e2, vnic_a1], "ocid1.nsg.app": [vnic_e2]},
                }
            ]
        }
        client_blk = MagicMock()
        client_blk.collect_full_tenancy_audit.return_value = audit_all_locked
        client_blk.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        prompter_blk = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_blk.is_interactive = True
        prompter_blk.select_one.side_effect = ["assign_nsg", ("vcn-prod", "10.1.0.0/16", nsg_ssh)]
        presenter_blk, out_blk, _ = _make_presenter(width=140)
        ctx_blk = oci_mgr.CommandContext(
            client=client_blk,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_blk,
            presenter=presenter_blk,
            args=argparse.Namespace(refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_blk) == 0
        # Top menu stays enabled because nsg-app is mutable, while NSG picker proactively disables nsg-ssh-admin
        op_dis = prompter_blk.select_one.call_args_list[0].kwargs["disabled_reasons"]
        assert op_dis[2] is None
        nsg_pick_call = prompter_blk.select_one.call_args_list[1]
        assert nsg_pick_call.kwargs["disabled_reasons"] == ["locked: sole SSH/Bastion path on all VMs", None]
        assert "2/2 VMs: amd-e2-oracle, arm-a1-oracle" in nsg_pick_call.args[1][0][0]
        assert "1/2 VMs: amd-e2-oracle" in nsg_pick_call.args[1][1][0]
        # Defense in depth: even if a locked NSG is passed programmatically, inner guard returns blocked noop
        assert "Detach blocked by safety policy" in out_blk.getvalue()
        prompter_blk.select_many.assert_not_called()
        client_blk.run_json_with_temp_files.assert_not_called()

        # 1a-top. When ONLY sole-SSH nsg-ssh-admin exists, top-level assign_nsg operation itself disables proactively
        audit_only_ssh = {
            "networks": [
                {
                    **audit_all_locked["networks"][0],
                    "nsgs": [nsg_ssh],
                    "nsg_rules": {"ocid1.nsg.ssh": [ws_ssh_rule, vcn_ssh_rule]},
                    "nsg_vnics": {"ocid1.nsg.ssh": [vnic_e2, vnic_a1]},
                }
            ]
        }
        client_only_ssh = MagicMock()
        client_only_ssh.collect_full_tenancy_audit.return_value = audit_only_ssh
        client_only_ssh.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        prompter_only_ssh = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_only_ssh.is_interactive = True
        prompter_only_ssh.select_one.side_effect = oci_mgr.UserCancelled()
        ctx_only_ssh = oci_mgr.CommandContext(
            client=client_only_ssh,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_only_ssh,
            presenter=presenter_blk,
            args=argparse.Namespace(refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False),
        )
        with pytest.raises(oci_mgr.UserCancelled):
            oci_mgr.VcnFirewallCommand().resolve_inputs(ctx_only_ssh)
        assert prompter_only_ssh.select_one.call_args.kwargs["disabled_reasons"][2] == "all NSGs locked: sole SSH/Bastion path"

        # 1b. Class 1 partial lock + Class 5 pure-attach default=True: locked VM cannot detach while unattached VM attaches
        vnic_unattached = {**vnic_a1, "nsg_ids": ["ocid1.nsg.app"], "nsg_names": ["nsg-app"]}
        audit_partial = {
            "networks": [
                {
                    **audit_all_locked["networks"][0],
                    "vnics": [vnic_e2, vnic_unattached],
                    "nsg_vnics": {"ocid1.nsg.ssh": [vnic_e2], "ocid1.nsg.app": [vnic_e2, vnic_unattached]},
                }
            ]
        }
        client_part = MagicMock()
        client_part.collect_full_tenancy_audit.return_value = audit_partial
        client_part.detect_workstation_public_ip.return_value = TEST_WORKSTATION_IP
        client_part.run_json.return_value = {"data": [{"id": "ocid1.vnic.a1", "nsg-ids": ["ocid1.nsg.app"]}]}
        prompter_part = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_part.is_interactive = True
        prompter_part.select_one.side_effect = ["assign_nsg", ("vcn-prod", "10.1.0.0/16", nsg_ssh)]
        # Even if mock omits locked vnic_e2, disabled_vnic_ids must prevent detaching vnic_e2
        prompter_part.select_many.return_value = ["ocid1.vnic.a1"]
        prompter_part.confirm.return_value = True
        presenter_part, _, _ = _make_presenter(width=140)
        ctx_part = oci_mgr.CommandContext(
            client=client_part,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_part,
            presenter=presenter_part,
            args=argparse.Namespace(refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_part) == 0
        # Because arm-a1-oracle is unattached, nsg-ssh-admin remains enabled in the NSG picker
        assert prompter_part.select_one.call_args_list[1].kwargs["disabled_reasons"] == [None, None]
        cb_map = {c.value: c for c in prompter_part.select_many.call_args.args[1] if isinstance(c, oci_mgr.questionary.Choice)}
        assert cb_map["ocid1.vnic.e2"].checked is True
        assert "sole SSH/Bastion path" in str(cb_map["ocid1.vnic.e2"].disabled)
        assert cb_map["ocid1.vnic.a1"].disabled is None
        # Pure attach (0 detaches) keeps default=True (Y/n) and writes only vnic_a1
        assert prompter_part.confirm.call_args.kwargs["default"] is True
        assert len(client_part.run_json_with_temp_files.call_args_list) == 1
        assert client_part.run_json_with_temp_files.call_args.args[1] == {"ids": ["ocid1.nsg.app", "ocid1.nsg.ssh"]}

        # 2a. Class 1 Hard Block in toggle_rules: sole TCP 22 rule pre-locked on NSG & legacy Security List
        _, sole_nsg_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=[ws_ssh_rule],
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        locked_nsg_items = oci_mgr.apply_sole_ssh_toggle_locks(
            sole_nsg_items,
            target_type="nsg",
            target_id="ocid1.nsg.ssh",
            target_label="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            current_target_rules=[ws_ssh_rule],
            attached_vnics=[vnic_e2],
            subnet_sl_ids_by_subnet={"ocid1.sub.p1": ["ocid1.sl.p1"]},
            sl_ingress_by_id={"ocid1.sl.p1": sl_icmp_only},
            nsg_rules_by_id={"ocid1.nsg.ssh": [ws_ssh_rule], "ocid1.nsg.app": []},
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        ssh_it = next(it for it in locked_nsg_items if it.protocol == "tcp" and it.port == 22)
        assert ssh_it.disabled_reason == "sole SSH/Bastion path (0 TCP 22 rules left)"

        vnic_no_ssh_nsg = {**vnic_e2, "nsg_ids": ["ocid1.nsg.app"], "nsg_names": ["nsg-app"]}
        _, sl_legacy_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="sl",
            target_name="Default Security List",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=sl_with_legacy_ssh,
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        locked_sl_items = oci_mgr.apply_sole_ssh_toggle_locks(
            sl_legacy_items,
            target_type="sl",
            target_id="ocid1.sl.p1",
            target_label="Default Security List",
            target_vcn_cidr="10.1.0.0/16",
            current_target_rules=sl_with_legacy_ssh,
            attached_vnics=[vnic_no_ssh_nsg],
            subnet_sl_ids_by_subnet={"ocid1.sub.p1": ["ocid1.sl.p1"]},
            sl_ingress_by_id={"ocid1.sl.p1": sl_with_legacy_ssh},
            nsg_rules_by_id={"ocid1.nsg.app": []},
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        sl_ssh_it = next(it for it in locked_sl_items if it.existing_rule and it.existing_rule.get("protocol") == "6")
        assert sl_ssh_it.disabled_reason == "sole SSH/Bastion path (attach SSH NSG first)"

        # 2b. Class 1 Batch Lockout Hard Block in toggle_rules: untoggling BOTH TCP 22 rules at once is rejected
        prompter_batch = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_batch.is_interactive = True
        prompter_batch.select_one.side_effect = [
            "toggle_rules",
            ("nsg", "ocid1.nsg.ssh", "nsg-ssh-admin", "10.1.0.0/16", [ws_ssh_rule, vcn_ssh_rule]),
        ]
        prompter_batch.select_many.return_value = []  # Untoggle BOTH workstation + VCN TCP 22 rules
        presenter_batch, out_batch, _ = _make_presenter(width=140)
        ctx_batch = oci_mgr.CommandContext(
            client=client_blk,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_batch,
            presenter=presenter_batch,
            args=argparse.Namespace(refresh_my_ip=False, nsg_id=None, security_list_id=None, port=None, protocol="tcp", source=None, description="", dry_run=False, yes=False),
        )
        assert oci_mgr.VcnFirewallCommand().run(ctx_batch) == 0
        assert "Rule removal blocked by safety policy" in out_batch.getvalue()
        client_blk.run_json_with_temp_files.assert_not_called()

        # 2c. Atomic TCP 22 swap (0.0.0.0/0 -> workstation /32) stays unlocked and passes safety check with default=False
        _, swap_items = oci_mgr.build_declarative_rule_toggle_model(
            target_type="nsg",
            target_name="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            target_rules=[legacy_any_ssh_rule],
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        swap_checked = oci_mgr.apply_sole_ssh_toggle_locks(
            swap_items,
            target_type="nsg",
            target_id="ocid1.nsg.ssh",
            target_label="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            current_target_rules=[legacy_any_ssh_rule],
            attached_vnics=[vnic_e2],
            subnet_sl_ids_by_subnet={"ocid1.sub.p1": ["ocid1.sl.p1"]},
            sl_ingress_by_id={"ocid1.sl.p1": sl_icmp_only},
            nsg_rules_by_id={"ocid1.nsg.ssh": [legacy_any_ssh_rule], "ocid1.nsg.app": []},
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        old_any_it = next(it for it in swap_checked if it.existing_rule_id == "r-any-ssh")
        new_ws_it = next(it for it in swap_checked if it.protocol == "tcp" and it.port == 22 and not it.initially_checked)
        assert old_any_it.disabled_reason is None
        swap_eval = oci_mgr.evaluate_rule_removal_safety(
            target_type="nsg",
            target_id="ocid1.nsg.ssh",
            target_label="nsg-ssh-admin",
            target_vcn_cidr="10.1.0.0/16",
            current_target_rules=[legacy_any_ssh_rule],
            to_remove=[old_any_it],
            to_add=[new_ws_it],
            attached_vnics=[vnic_e2],
            subnet_sl_ids_by_subnet={"ocid1.sub.p1": ["ocid1.sl.p1"]},
            sl_ingress_by_id={"ocid1.sl.p1": sl_icmp_only},
            nsg_rules_by_id={"ocid1.nsg.ssh": [legacy_any_ssh_rule], "ocid1.nsg.app": []},
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        assert swap_eval["blocked"] is False
        assert swap_eval["requires_explicit_no_default"] is True

        # 3. Class 1b Soft Guard (Zero-Trust Bastion-Only): detaching nsg-ssh-admin when nsg-bastion-ssh keeps VCN TCP 22
        vnic_dual_ssh = {
            **vnic_e2,
            "nsg_ids": ["ocid1.nsg.ssh", "ocid1.nsg.bastion"],
            "nsg_names": ["nsg-ssh-admin", "nsg-bastion-ssh"],
        }
        bastion_verdict = oci_mgr.evaluate_vnic_nsg_detach_safety(
            vnic_dual_ssh,
            "ocid1.nsg.ssh",
            "nsg-ssh-admin",
            vcn_cidr="10.1.0.0/16",
            subnet_sl_rules=sl_icmp_only,
            nsg_rules_by_id={"ocid1.nsg.ssh": [ws_ssh_rule], "ocid1.nsg.bastion": [vcn_ssh_rule]},
            vcn_nsgs=[nsg_ssh, nsg_bastion],
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        assert bastion_verdict["blocked"] is False
        assert bastion_verdict["requires_explicit_no_default"] is True
        assert any("Direct SSH Notice" in w and "OCI Bastion" in w for w in bastion_verdict["warnings"])

        # 4. Class 3 Soft Guard (Last-NSG 0/5 NSGs): legacy SL keeps SSH open, detaching sole NSG emits Last-NSG Notice
        vnic_last_nsg = {**vnic_e2, "nsg_ids": ["ocid1.nsg.app"], "nsg_names": ["nsg-app"]}
        last_nsg_verdict = oci_mgr.evaluate_vnic_nsg_detach_safety(
            vnic_last_nsg,
            "ocid1.nsg.app",
            "nsg-app",
            vcn_cidr="10.1.0.0/16",
            subnet_sl_rules=sl_with_legacy_ssh,
            nsg_rules_by_id={"ocid1.nsg.app": []},
            vcn_nsgs=[nsg_app],
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        assert last_nsg_verdict["blocked"] is False
        assert last_nsg_verdict["requires_explicit_no_default"] is True
        assert any("Last-NSG Notice" in w and "0/5 NSGs" in w for w in last_nsg_verdict["warnings"])

        # 5. Class 4 Soft Guard (NSG-to-NSG Rule Reference): nsg-db references nsg-app -> emits NSG Reference Notice
        db_ref_rule = {
            "id": "r-db-from-app",
            "direction": "INGRESS",
            "protocol": "6",
            "source": "ocid1.nsg.app",
            "source-type": "NETWORK_SECURITY_GROUP",
            "tcp-options": {"destination-port-range": {"min": 5432, "max": 5432}},
            "description": "Allow PostgreSQL from nsg-app",
        }
        ref_verdict = oci_mgr.evaluate_vnic_nsg_detach_safety(
            vnic_e2,
            "ocid1.nsg.app",
            "nsg-app",
            vcn_cidr="10.1.0.0/16",
            subnet_sl_rules=sl_icmp_only,
            nsg_rules_by_id={"ocid1.nsg.ssh": [ws_ssh_rule], "ocid1.nsg.app": [], "ocid1.nsg.db": [db_ref_rule]},
            vcn_nsgs=[nsg_ssh, nsg_app, nsg_db],
            workstation_cidr=TEST_WORKSTATION_CIDR,
        )
        assert ref_verdict["blocked"] is False
        assert ref_verdict["requires_explicit_no_default"] is True
        assert any("NSG Reference Notice" in w and "nsg-db" in w for w in ref_verdict["warnings"])

    def test_audit_compute_last_and_storage_volume_crud_commands(self) -> None:
        ad1 = "dPFL:US-ASHBURN-AD-1"
        ad3 = "dPFL:US-ASHBURN-AD-3"
        vm_prod = oci_mgr.ComputeInstance(
            id="ocid1.inst.e2",
            display_name="amd-e2-oracle",
            state="RUNNING",
            shape="VM.Standard.E2.1.Micro",
            ocpus=1.0,
            memory_gb=1.0,
            availability_domain=ad3,
            fault_domain="FAULT-DOMAIN-1",
            compartment_id="ocid1.comp.prod",
            public_ips=(TEST_VM_IP_3,),
            private_ips=("10.1.0.108",),
            vcn_names=("vcn-prod",),
            subnet_names=("snet-prod",),
            nsg_names=("nsg-ssh-admin",),
            boot_volume_gb=47,
        )
        vm_other_ad = oci_mgr.ComputeInstance(
            id="ocid1.inst.a1u",
            display_name="arm-a1-ubuntu",
            state="RUNNING",
            shape="VM.Standard.A1.Flex",
            ocpus=2.0,
            memory_gb=12.0,
            availability_domain=ad1,
            fault_domain="FAULT-DOMAIN-1",
            compartment_id="ocid1.comp.nonprod",
            public_ips=(TEST_VM_IP_4,),
            private_ips=("10.0.0.183",),
            vcn_names=("large-vcn",),
            subnet_names=("large-public-subnet",),
            boot_volume_gb=47,
        )
        bv_attached = oci_mgr.VolumeRecord(
            id="ocid1.bootvolume.attached1",
            volume_type="BOOT",
            name="amd-e2-oracle (Boot Volume)",
            size_gb=47,
            vpu=10,
            state="AVAILABLE",
            owner_instance_id="ocid1.inst.e2",
            owner_instance_name="amd-e2-oracle",
            attachment="ATTACHED",
            ad=ad3,
            compartment_id="ocid1.comp.prod",
        )
        bv_orphan = oci_mgr.VolumeRecord(
            id="ocid1.bootvolume.orphan1",
            volume_type="BOOT",
            name="amd-e2-oracle (Boot Volume)",
            size_gb=47,
            vpu=10,
            state="AVAILABLE",
            owner_instance_id=None,
            owner_instance_name=None,
            attachment="UNUSED (ORPHAN)",
            ad=ad3,
            compartment_id="ocid1.comp.prod",
        )
        blk_detached = oci_mgr.VolumeRecord(
            id="ocid1.volume.detached1",
            volume_type="BLOCK",
            name="vol-data-01",
            size_gb=50,
            vpu=10,
            state="AVAILABLE",
            owner_instance_id=None,
            owner_instance_name=None,
            attachment="UNUSED (ORPHAN)",
            ad=ad3,
            compartment_id="ocid1.comp.prod",
        )
        blk_attached = oci_mgr.VolumeRecord(
            id="ocid1.volume.attached1",
            volume_type="BLOCK",
            name="vol-db-01",
            size_gb=50,
            vpu=10,
            state="AVAILABLE",
            owner_instance_id="ocid1.inst.e2",
            owner_instance_name="amd-e2-oracle",
            attachment="ATTACHED",
            ad=ad3,
            compartment_id="ocid1.comp.prod",
        )

        # 1. AuditTenancyCommand renders Compute Instances strictly LAST (after overview, billing, keys, network, storage)
        audit_full = {
            "tenancy_ocid": "ocid1.tenancy.test",
            "region": "us-ashburn-1",
            "home_region": "us-ashburn-1",
            "compartments": [{"id": "ocid1.comp.prod", "name": "cmp-prod"}],
            "availability_domains": [ad1, ad3],
            "instances": [vm_prod, vm_other_ad],
            "volumes": [bv_attached, bv_orphan, blk_detached, blk_attached],
            "storage_summary": {
                "boot_gb": 94,
                "block_gb": 100,
                "total_gb": 194,
                "orphan_count": 2,
                "free_storage_limit_gb": 200,
            },
            "shape_usage": {"amd_micro_count": 1, "arm_a1_ocpus": 2.0, "arm_a1_memory_gb": 12.0},
            "quota_billing": {
                "plan_type": "PAYG",
                "vcn_limit": 50,
                "total_cost": 0.0,
                "currency": "USD",
                "budgets": [{"name": "safety_net", "amount": 1.0, "state": "ACTIVE"}],
                "sku_rows": [],
                "usage_window": "2026-12-01 -> 2026-12-15",
                "shapes": {},
                "compute_limit_index": {},
            },
            "networks": [
                {
                    "vcn": {"id": "ocid1.vcn.p1", "display-name": "vcn-prod", "cidr-blocks": ["10.1.0.0/16"]},
                    "attached_instance_count": 1,
                    "subnets": [],
                    "route_tables": [],
                    "gateway_names": {},
                    "local_peering_gateways": [],
                    "security_lists": [],
                    "nsgs": [{"id": "ocid1.nsg.ssh", "display-name": "nsg-ssh-admin"}],
                    "nsg_rules": {
                        "ocid1.nsg.ssh": [
                            {
                                "direction": "INGRESS",
                                "protocol": "6",
                                "source": TEST_WORKSTATION_CIDR,
                                "tcp-options": {"destination-port-range": {"min": 22, "max": 22}},
                                "description": "Workstation SSH access",
                            }
                        ]
                    },
                    "nsg_vnics": {
                        "ocid1.nsg.ssh": [
                            {
                                "instance_name": "amd-e2-oracle",
                                "private_ip": "10.1.0.108",
                                "is_primary": True,
                                "nsg_ids": ["ocid1.nsg.ssh"],
                                "vnic_id": "ocid1.vnic.e2",
                            }
                        ]
                    },
                }
            ],
            "api_keys": [{"fingerprint": "aa:bb:cc", "time-created": "2026-12-12T00:00:00"}],
        }
        client_aud = MagicMock()
        client_aud.active_fingerprint = "aa:bb:cc"
        client_aud.collect_full_tenancy_audit.return_value = audit_full
        presenter_aud, out_aud, _ = _make_presenter(width=150)
        ctx_aud = oci_mgr.CommandContext(
            client=client_aud,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_aud,
            args=argparse.Namespace(command="audit", compartment_id=None, months=1, section=None, include_terminated=False, json_output=False),
        )
        assert oci_mgr.AuditTenancyCommand().run(ctx_aud) == 0
        aud_txt = out_aud.getvalue()
        pos_box1 = aud_txt.index("[1] Tenancy, Billing, and IAM Keys")
        pos_keys = aud_txt.index("OCI IAM API Signing Keys")
        pos_box2 = aud_txt.index("[2] Networking (1 VCNs)")
        pos_nsg = aud_txt.index("Network Security Groups (1) - vcn-prod")
        pos_box3 = aud_txt.index("[3] Storage (Boot & Block Volumes: 4 | 194/200 GB)")
        pos_vol = aud_txt.index("Boot & Block Volumes (4)")
        pos_box4 = aud_txt.index("[4] Compute Instances (2)")
        pos_comp = aud_txt.index("Compute Instances (2)")
        assert pos_box1 < pos_keys < pos_box2 < pos_nsg < pos_box3 < pos_vol < pos_box4 <= pos_comp
        assert "NSG Rules:" not in aud_txt
        assert "Workstation SSH access" in aud_txt
        assert "vol-delete" in aud_txt

        # 2. DeleteVolumeCommand disables attached volumes proactively, deletes orphan boot volume via bv boot-volume delete
        orphans, ordered_del = oci_mgr.classify_volume_deletion_eligibility([bv_attached, bv_orphan])
        assert [v.id for v in orphans] == ["ocid1.bootvolume.orphan1"]
        assert ordered_del[0][1] is None
        assert "attached to amd-e2-oracle" in str(ordered_del[1][1])

        client_del = MagicMock()
        client_del.collect_full_tenancy_audit.return_value = {**audit_full, "volumes": [bv_attached, bv_orphan]}
        prompter_del = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_del.is_interactive = True
        prompter_del.select_one.return_value = bv_orphan
        prompter_del.require_typed_confirmation.return_value = True
        presenter_del, out_del, _ = _make_presenter(width=140)
        ctx_del = oci_mgr.CommandContext(
            client=client_del,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_del,
            presenter=presenter_del,
            args=argparse.Namespace(volume_id=None, dry_run=False, yes=False),
        )
        assert oci_mgr.DeleteVolumeCommand().run(ctx_del) == 0
        assert prompter_del.select_one.call_args.kwargs["disabled_reasons"][0] is None
        assert "attached to amd-e2-oracle" in str(prompter_del.select_one.call_args.kwargs["disabled_reasons"][1])
        client_del.run_json.assert_called_once_with(
            ["bv", "boot-volume", "delete", "--boot-volume-id", "ocid1.bootvolume.orphan1", "--force", "--wait-for-state", "TERMINATED"],
            timeout=300,
        )
        assert "reclaimed 47 GB" in out_del.getvalue()

        # Headless DeleteVolumeCommand blocks deleting an ATTACHED volume
        ctx_del_blk = oci_mgr.CommandContext(
            client=client_del,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_del,
            args=argparse.Namespace(volume_id="ocid1.bootvolume.attached1", dry_run=False, yes=True),
        )
        with pytest.raises(oci_mgr.OciPermanentApiError, match="Deletion blocked by safety policy"):
            oci_mgr.DeleteVolumeCommand().resolve_inputs(ctx_del_blk)

        # 3. VolumeAttachCommand disables cross-AD VMs on attach and uses default=False + SUCCEEDED wait state on detach
        client_att = MagicMock()
        client_att.collect_full_tenancy_audit.return_value = audit_full
        prompter_att = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_att.is_interactive = True
        prompter_att.select_one.side_effect = ["attach", blk_detached, vm_prod]
        prompter_att.confirm.return_value = True
        presenter_att, _, _ = _make_presenter(width=140)
        ctx_att = oci_mgr.CommandContext(
            client=client_att,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_att,
            presenter=presenter_att,
            args=argparse.Namespace(action=None, volume_id=None, instance_id=None, read_only=False, dry_run=False, yes=False),
        )
        assert oci_mgr.VolumeAttachCommand().run(ctx_att) == 0
        vm_pick_dis = prompter_att.select_one.call_args_list[2].kwargs["disabled_reasons"]
        assert vm_pick_dis[0] is None
        assert "different AD" in str(vm_pick_dis[1])
        assert "--wait-for-state" in client_att.run_json.call_args.args[0]
        assert "ATTACHED" in client_att.run_json.call_args.args[0]

        client_det = MagicMock()
        client_det.collect_full_tenancy_audit.return_value = audit_full
        client_det.run_json.side_effect = [
            {"data": [{"id": "ocid1.volatt.1", "lifecycle-state": "ATTACHED"}]},
            {"data": {}},
        ]
        prompter_det = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_det.is_interactive = True
        prompter_det.select_one.side_effect = ["detach", blk_attached]
        prompter_det.confirm.return_value = True
        presenter_det, out_det, _ = _make_presenter(width=140)
        ctx_det = oci_mgr.CommandContext(
            client=client_det,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_det,
            presenter=presenter_det,
            args=argparse.Namespace(action=None, volume_id=None, instance_id=None, read_only=False, dry_run=False, yes=False),
        )
        assert oci_mgr.VolumeAttachCommand().run(ctx_det) == 0
        assert prompter_det.confirm.call_args.kwargs["default"] is False
        assert "umount" in out_det.getvalue()
        assert client_det.run_json.call_args_list[1].args[0] == [
            "compute", "volume-attachment", "detach", "--volume-attachment-id", "ocid1.volatt.1", "--force", "--wait-for-state", "SUCCEEDED"
        ]

        # 4. CreateVolumeCommand enforces 50 GB floor and flips confirmation to default=False when exceeding 200 GB free pool
        client_cr = MagicMock()
        client_cr.collect_full_tenancy_audit.return_value = audit_full
        client_cr.run_json.return_value = {"data": {"id": "ocid1.volume.new50"}}
        prompter_cr = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_cr.is_interactive = True
        prompter_cr.select_one.side_effect = [("ocid1.comp.prod", "cmp-prod"), ad3, None]
        prompter_cr.text_validated.side_effect = ["vol-extra", "50"]
        prompter_cr.confirm.return_value = True
        presenter_cr, out_cr, _ = _make_presenter(width=140)
        ctx_cr = oci_mgr.CommandContext(
            client=client_cr,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_cr,
            presenter=presenter_cr,
            args=argparse.Namespace(compartment_id=None, ad=None, name=None, size_gb=None, attach_instance_id=None, dry_run=False, yes=False),
        )
        assert oci_mgr.CreateVolumeCommand().run(ctx_cr) == 0
        assert prompter_cr.confirm.call_args.kwargs["default"] is False
        assert "Always Free Storage Notice" in out_cr.getvalue()
        assert client_cr.run_json.call_args.args[0][:3] == ["bv", "volume", "create"]

        # 5. VolumeBackupCommand creates FULL boot backup and lists backups within 5-free cap
        client_bk = MagicMock()
        client_bk.collect_full_tenancy_audit.return_value = audit_full
        client_bk.run_json.side_effect = [
            {"data": []},
            {"data": []},
            {"data": {"id": "ocid1.bootvolumebackup.1"}},
        ]
        prompter_bk = MagicMock(spec=oci_mgr.InteractivePrompter)
        prompter_bk.is_interactive = True
        prompter_bk.select_one.side_effect = ["create", bv_attached]
        prompter_bk.text_validated.return_value = "pre-migration-snap"
        prompter_bk.confirm.return_value = True
        presenter_bk, _, _ = _make_presenter(width=140)
        ctx_bk = oci_mgr.CommandContext(
            client=client_bk,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=prompter_bk,
            presenter=presenter_bk,
            args=argparse.Namespace(action=None, volume_id=None, backup_id=None, name=None, backup_type="FULL", dry_run=False, yes=False),
        )
        assert oci_mgr.VolumeBackupCommand().run(ctx_bk) == 0
        assert client_bk.run_json.call_args_list[2].args[0] == [
            "bv", "boot-volume-backup", "create", "--boot-volume-id", "ocid1.bootvolume.attached1",
            "--type", "FULL", "--display-name", "pre-migration-snap", "--wait-for-state", "AVAILABLE",
        ]

        # 6. VolumeResizeCommand expands a BLOCK volume via bv volume update (while keeping VmResizeBootVolumeCommand alias)
        assert oci_mgr.VmResizeBootVolumeCommand is oci_mgr.VolumeResizeCommand
        client_rs = MagicMock()
        client_rs.collect_full_tenancy_audit.return_value = audit_full
        client_rs.run_json.return_value = {"data": {"id": "ocid1.volume.attached1"}}
        ctx_rs = oci_mgr.CommandContext(
            client=client_rs,
            store=MagicMock(),
            policy=oci_mgr.AlwaysFreePolicyEngine(),
            prompter=oci_mgr.InteractivePrompter(is_interactive=False),
            presenter=presenter_bk,
            args=argparse.Namespace(instance_id=None, volume_id="ocid1.volume.attached1", size_gb=60, dry_run=False, yes=True),
        )
        assert oci_mgr.VolumeResizeCommand().run(ctx_rs) == 0
        client_rs.run_json.assert_called_once_with(
            ["bv", "volume", "update", "--volume-id", "ocid1.volume.attached1", "--size-in-gbs", "60", "--wait-for-state", "AVAILABLE"],
            timeout=300,
        )
