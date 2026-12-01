# Unified Inspector Specification

[Docs Home](../README.md) / [Design](README.md) / Unified Inspector

---

`InspectorCoordinator` (`crates/shellumi-app/src/ui/inspector/coordinator.rs`) is the single authoritative state machine for viewing, creating, and editing objects across Shellumi.

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> OpenView: open(vault, target, View)
    Closed --> OpenEdit: open(vault, target, Create/Edit)
    OpenView --> OpenEdit: Switch to Edit
    OpenEdit --> GuardPrompt: Navigate / Close while is_dirty()
    GuardPrompt --> OpenEdit: Keep Editing
    GuardPrompt --> Closed: Discard or Save completes
    OpenEdit --> OpenView: complete_save()
```

## Mandatory Invariants

1. **At Most One Inspector Per Window:** Opening a new target replaces the active inspector; panels never stack.
2. **Presentations:** Uses `Side` (right split pane, preferred `380–420px`) when both panes can fit at least `320px`. Prefer `560px` primary content where possible, compress the inspector on compact windows, and switch to `FocusedContent` (with sticky `← Back` bar) only below `640px` of available workspace.
3. **10 Supported Targets:** `Host`, `Group`, `Identity`, `Snippet`, `Tunnel`, `Workspace`, `Vault`, `Provider`, `TeamMember`, and `Session` (live remote desktop telemetry).
4. **Dirty-State Navigation Guards:** Switching host, tab, page, vault, or closing the window while dirty prompts `Save`, `Discard`, or `Keep Editing` (`NavigationRequest`).
5. **Async Generation & Multi-Vault Isolation:** `start_save()` / `complete_save()` bind operations to `(vault_id, generation)` so stale async responses from a previous vault or target never mutate current state.
6. **Inline Identity Creation:** Host Edit/Create allows selecting an existing identity, storing host-private credentials, or creating a reusable identity inline (`Save as Identity`) atomically.

## Progressive disclosure for host editing

Host create/edit now uses one scrollable form. The protocol is a compact dropdown, with name and required connection fields visible by default. Authentication, organization, serial settings, jump host and advanced options use independent expandable sections; protocol capabilities determine which sections are present. All form entities remain in the original generation-scoped draft when sections collapse. Save and Cancel stay in the footer. Existing editor errors use compact shared notices with explicit diagnostic copying. Native keyboard navigation, layout and save/cancel acceptance remain to be verified.
