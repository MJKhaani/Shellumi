#!/usr/bin/env python3
"""Fast, deliberately scoped architecture gate for the shared UI migration."""

from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "crates/shellumi-app/src"
UI = ROOT / "crates/shellumi-ui"
ERRORS = []


def require(condition, message):
    if not condition:
        ERRORS.append(message)


def manifest(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def dependencies(data):
    result = {}
    for table in ("dependencies", "dev-dependencies", "build-dependencies"):
        result.update(data.get(table, {}))
    for target in data.get("target", {}).values():
        result.update(dependencies(target))
    return result


workspace = manifest(ROOT / "Cargo.toml")
members = workspace["workspace"]["members"]
require("crates/shellumi-ui" in members, "shellumi-ui must be a workspace member")
for member in members:
    info = manifest(ROOT / member / "Cargo.toml")
    name = info["package"]["name"]
    deps = dependencies(info)
    resolved = {
        value.get("package", key) if isinstance(value, dict) else key
        for key, value in deps.items()
    }
    if name == "shellumi-ui":
        require(resolved == {"gpui", "tracing"}, "shellumi-ui may use only GPUI and structured logging")
    elif name == "shellumi-app":
        require("shellumi-ui" in resolved, "app must consume shellumi-ui")
    else:
        require(
            not resolved.intersection({"gpui", "shellumi-ui", "shellumi-app"}),
            f"{name}: domain/protocol crate depends on presentation layer",
        )

facades = {
    "theme.rs": "theme",
    "ui/layout.rs": "layout",
    **{
        f"ui/components/{name}.rs": f"components::{name}"
        for name in ("button", "form", "inspector_shell", "popover", "status", "safety_alert")
    },
}
for path, module in facades.items():
    lines = [
        line.strip()
        for line in (APP / path).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith(("//", "#!["))
    ]
    require(
        lines == [f"pub use shellumi_ui::{module}::*;"],
        f"{path}: compatibility facade must not duplicate shared code",
    )

for path in (UI / "src").rglob("*.rs"):
    source = path.read_text(encoding="utf-8")
    require(
        not re.search(r"\b(shellumi_app|shellumi_core|shellumi_storage|shellumi_terminal|shellumi_rdp|shellumi_vnc|shellumi_remote_desktop)\s*::", source),
        f"{path.relative_to(ROOT)}: domain or application dependency in UI",
    )

toolbar = (APP / "ui/remote_desktop_session.rs").read_text(encoding="utf-8")
for removed_control in ("rd-fullscreen", "rd-disconnect"):
    require(
        removed_control not in toolbar,
        f"{removed_control}: session tools must not reintroduce this removed action",
    )
require(
    re.search(r'AppButton::compact_toolbar\(\s*\("rd-side-tab"\s*,', toolbar),
    "Remote desktop tools tabs must use the shared compact toolbar control",
)

require("side_panel::overlay(" in toolbar, "Remote desktop must use the shared floating side panel")
terminal_tools = (APP / "ui/terminal_tools.rs").read_text(encoding="utf-8")
require("side_panel::overlay(" in terminal_tools, "Terminal must use the shared floating side panel")

infra = (APP / "ui/infra_modal.rs").read_text(encoding="utf-8")
for name in (
    "export-ansible-ini-btn", "export-ansible-yaml-btn",
):
    require(
        bool(re.search(r'AppButton::control\(\s*\(?"' + name + r'"\s*,', infra)),
        f"{name}: infrastructure inventory must use the shared theme-aware button",
    )
require(not re.search(r"\brgb\(0x", infra), "Infrastructure inventory uses literal RGB colors")
cloud = (APP / "ui/cloud_discovery.rs").read_text(encoding="utf-8")
managed = (APP / "ui/managed_discovery.rs").read_text(encoding="utf-8")
require(
    "inventory_source_card(" in cloud
    and "AppButton::control(" in cloud
    and "combo_box_trigger(" in cloud
    and 'segmented_group("cloud-azure-auth"' in cloud
    and "inventory_source_card(" in managed
    and "combo_box_trigger(" in managed,
    "Discovery provider tabs, source cards, and identity combos must use shared controls",
)
require("infra-modal-overlay" not in infra, "Infrastructure must render as a shared page")
require(
    'page_tab_strip("infrastructure-tabs")' in infra and bool(re.search(r"page_tab\(\s*id,\s*label,", infra)),
    "Infrastructure sections must use the shared page tabs",
)
require(
    "infra-tab-discovered" not in infra and "InfraModalTab::Discovered" not in infra,
    "Provider results belong in Providers, not a separate tab",
)

for dialog, names in {
    "diagnostics_modal": ("dismiss-diagnostics-modal-btn", "diag-tab-health", "diag-tab-benchmarks", "rerun-diagnostics-btn", "rerun-benchmarks-btn"),
    "team_modal": ("dismiss-team-modal-btn", "team-tab-vaults", "team-tab-members", "team-tab-audit", "create-vault-submit-btn", "invite-submit-btn"),
}.items():
    source = (APP / f"ui/{dialog}.rs").read_text(encoding="utf-8")
    require(not re.search(r"\brgb\(0x", source), f"{dialog} uses literal RGB colors")
    for name in names:
        require(bool(re.search(r'AppButton::control\(\s*"' + name + r'"\s*,', source)),
                f"{name}: must use the shared theme-aware button")

hosts = (APP / "hosts_view.rs").read_text(encoding="utf-8")
hosts_popovers = (APP / "ui/hosts_popovers.rs").read_text(encoding="utf-8")
require(
    'AppButton::responsive_toolbar(' in hosts and '"hosts-team-invite"' in hosts,
    "Hosts must keep the shared team and profile toolbar control",
)
require(
    '"profile-opt-invite-members"' in hosts_popovers and "app.open_invite_modal(cx)" in hosts_popovers,
    "Hosts team and profile menu must keep its invite action",
)
require(
    "invite_banner" not in hosts and '"team-invite-banner"' not in hosts
    and "app.open_invite_modal(cx)" not in hosts,
    "Hosts inventory must not duplicate the invite action outside the menu",
)

group_inspector = (APP / "ui/inspector/group.rs").read_text(encoding="utf-8")
group_view = group_inspector.split("fn render_group_view_inspector", 1)[-1].split(
    "fn render_group_edit_inspector", 1
)[0]
require(
    re.search(
        r"InspectorShell::footer\(\s*open_group,\s*Some\(edit_btn\),\s*Some\(delete\.into_any_element\(\)\)",
        group_view,
    )
    and '"Connect Direct Hosts"' not in group_view
    and "app.open_invite_modal" not in group_view,
    "Group Inspector footer should contain Open group, Edit, and an isolated Remove action",
)

if ERRORS:
    for error in ERRORS:
        print(f"UI architecture: {error}", file=sys.stderr)
    sys.exit(1)

print("UI architecture checks passed (dependency boundary, facades, migrated controls)")
