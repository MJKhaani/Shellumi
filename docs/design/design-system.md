# Design System

[Docs Home](../README.md) / [Design](README.md) / Design System

---

## Shared presentation layer

The `shellumi-ui` workspace crate owns semantic theme tokens, standard buttons,
form wrappers, inspector shell, popover placement, status and safety alerts, and
pure responsive geometry. It depends only on GPUI; application and protocol
services remain outside it. The former app module paths are compatibility
re-exports, not independent implementations.

The existing graphite palette is preserved (window `0x1c1c1e`, content
`0x18181a`, sidebar `0x252528`, accent `0x0a84ff`). Use `ShellumiTheme`
semantic tokens; `MacTheme` remains a compatibility alias during migration.
Use `AppButton` variants and the shared toolbar constructor for ordinary actions.
The shared form and inspector contracts constrain available width and scrolling.

Text input, typed icon resolution, additional feature-specific controls, strict
action-aware button APIs, and the component gallery remain migration work.
Do not report the design system as fully consolidated until those paths are
migrated and native acceptance is recorded. No new duplicate controls or theme
definitions should be added in feature views.

Functional controls should use the existing Shellumi icon pack, with
platform-specific window control conventions as a justified exception.
Run the architecture check with:

```sh
python3 scripts/verify-ui-architecture.py
```

The check is a structural guard, not a visual or native integration test.

## Semantic inline notices

Use `notice_card(NoticeKind, icon, message)` for informational, success, warning and error states. Existing form notice helpers delegate to this shared component. Errors display a bounded Unicode-safe summary and a user-triggered **Copy full error** action with the complete sanitized diagnostic. Pass only secret-safe user-facing error messages; never pass raw protocol payloads, credentials or command lines. Warning text stays visible, rather than hiding security guidance. The shared disclosure header supports compact editors with application-owned expansion state.


### Inspector field requirements and selectors

Use `required_field` or `TextField::required(true)` / `PasswordField::required(true)` for values required by the active validation path. Do not append literal asterisks to labels. Optional or inherited values must remain optional. The shared `combo_box`, `combo_box_trigger` and `combo_box_option` primitives render a floating, scrollable choice list without expanding the form. Feature state owns the selected value and enforces vault and draft generation checks. Remote desktop uses the shared 32px icon-only button with contextual tooltips; the session tab supplies the host name.
