# GPUI animation guide for Shellumi agents

[Development](README.md) / [Coding standards](coding-standards.md) / GPUI animation

Use motion to answer a question the user might have. Which panel just opened? Which item did I select? Where did the message go? If the change is already clear, keep the surface still.

Both [shellumi-ui](../../crates/shellumi-ui/Cargo.toml) and [shellumi-app](../../crates/shellumi-app/Cargo.toml) pin **GPUI 0.2.2**. Start with [the shared motion module](../../crates/shellumi-ui/src/motion.rs). The timings below describe the current implementation. The Rust snippets illustrate how to extend these patterns.

## Choose the smallest useful effect

| User action | Existing helper | Current effect | Example to inspect |
| --- | --- | --- | --- |
| Open an anchored menu | `enter` with `Entrance::Popover` | 165 ms, 58% to opaque, fixed position | [Vault and tab menus](../../crates/shellumi-app/src/lib.rs) |
| Open the palette or a task dialog | `enter` with `Entrance::Dialog` | 195 ms, 10 px rise, 62% to opaque | [Command palette](../../crates/shellumi-app/src/ui/command_palette.rs) |
| Open an inspector | `enter` with `Entrance::Inspector` | 205 ms, 12 px from the right, 62% to opaque | [Inspector composition](../../crates/shellumi-app/src/app_render.rs) |
| Navigate to an inventory section | `enter` with `Entrance::Inventory` | 205 ms, 50% to opaque | [Route eligibility and tests](../../crates/shellumi-app/src/app_render.rs) |
| Enter a supported setup step | `enter` with `Entrance::Wizard` | 195 ms, 6 px rise, 62% to opaque | [Setup window](../../crates/shellumi-app/src/ui/setup_wizard_window.rs) |
| Switch Settings categories or Discovery steps | `enter` with `Entrance::Section` | 175 ms, 62% to opaque, fixed position | [Settings content](../../crates/shellumi-app/src/desktop/settings.rs) |
| Change an ordinary switch | `ThumbMotion` inside the shared control | 145 ms, thumb reverses from its current position | [Switch controls](../../crates/shellumi-ui/src/components/form.rs) |
| Select a navigation item | `selection` | 175 ms, centered accent grows from 10% to 60% of the edge | [Sidebar and rail](../../crates/shellumi-app/src/lib.rs) |
| Preview a theme | `theme_transition` | Previous surface fades from 32% to clear over 195 ms | [Preview state](../../crates/shellumi-app/src/ui/setup_wizard_appearance.rs) |
| Show or dismiss a transient notice | `enter` with `Entrance::Notice`, then `notice_exit` | 145 ms in from 58%, 90 ms out | [Notice lifecycle](../../crates/shellumi-app/src/desktop.rs) |

Entrances use smoothstep. The midpoint retains half the travel, which keeps short movements visible. Dialog, Inspector and Wizard apply relative insets to an unpositioned root while reserving its final space. Never apply these variants to an absolutely positioned menu or a view that already sets its own insets. The shared tests check that they start at least half visible, finish opaque and last at most 220 ms. Keep durations and easing in the shared module. Avoid layering several fades on one subtree because their opacities compound.

## Add motion to an existing view

1. Identify the event, the target surface and the condition that ends the effect. Check whether its parent already animates.
2. Keep the decision in `shellumi-app`. Use `self.desktop.preferences.animations_enabled` in the main window or `self.interface_animations` in the setup wizard. Pass the resolved boolean into shared UI. See [Interface animations](../user-guide/settings.md).
3. Build the final element with its existing focus handles, controls, semantics and listeners. Wrap the styled element before calling `into_any_element()`. Insert the result in the same layout slot.
4. Keep the animation ID stable during the event. Trigger the next entrance only on a new opening or deliberate navigation. Keep the surrounding scroll container and keyboard focus stable.

For example, in a renderer that already creates a GPUI `Div` named `panel` for an open popover and a parent named `overlay`:

```rust
use shellumi_ui::motion::{self, Entrance};

let content = motion::enter(
    panel,
    "discovery-options-entrance",
    self.desktop.preferences.animations_enabled,
    Entrance::Popover,
);
overlay.child(content)
```

Render this branch only while the popover is open. Keep the backdrop outside the wrapper. A search keystroke, validation message or network update should preserve the same ID. For multiple siblings, use a scoped ID such as `("discovery-option", stable_id)` with a stable numeric identifier. Avoid filtered indices, timestamps, random IDs, credentials and message text.

### Worked example — Discovery

[Discovery](../../crates/shellumi-app/src/ui/infra_modal.rs) keys a single fade below the tab header by source and review step. JumpServer uses the same step index for the indicator and the transition. Typing, selecting rows and receiving results within a step preserve that key. [Route rendering](../../crates/shellumi-app/src/app_render.rs) delegates to Settings and Discovery so the whole page does not fade at the same time. Never animate each row of a virtual list as it enters the viewport.

### Interruptible switches

Pass the resolved preference to the shared switch as its animation argument. Use `false` for trust decisions and recovery confirmation. The track reflects the actual state immediately. The thumb keeps window-local state under its parent's ID, initializes at the first value and requests frames only during travel. Rapid toggles retarget from the sampled position. When disabled, the control renders its final thumb directly.

## Understand GPUI before adding a helper

Read the versioned [Animation API](https://docs.rs/gpui/0.2.2/gpui/struct.Animation.html), [AnimationExt API](https://docs.rs/gpui/0.2.2/gpui/trait.AnimationExt.html) and [animation element implementation](https://docs.rs/gpui/0.2.2/src/gpui/elements/animation.rs.html). Recheck these when upgrading GPUI.

- `Animation::new(duration)` starts as a linear one-shot. Supply a positive duration. Use the final style directly when motion is disabled. Zero duration is unsafe because GPUI divides elapsed time by duration.
- `with_animation(id, animation, animator)` supplies the element and eased progress. GPUI stores timing by the element's scoped identity and requests frames while active. The callback runs during layout and can be called again at the endpoint. Keep it pure and inexpensive. Avoid I/O, logging per frame, state mutations, timers and manual redraw loops.
- `with_easing` maps normalized time to progress. Keep results finite and in the inclusive range 0–1. For a one-way entrance, start at 0, end at 1 and avoid reversals.
- `with_animations` passes a stage index and progress local to that stage. Supply a nonempty sequence and keep its shape stable for that ID. Match each stage's end to the next stage's start. A repeating stage prevents later stages from running.
- `repeat()` keeps requesting frames. Reserve it for meaningful activity with a visible stopping condition. Remove the wrapper when idle, hidden or disabled. For custom canvas painting, request [the next frame](https://docs.rs/gpui/0.2.2/gpui/struct.Window.html#method.request_animation_frame) only while needed. See [host reachability](../../crates/shellumi-app/src/host_reachability.rs) for the distinction between a measured reply and a labeled preview.

For a genuinely new effect, add the reusable presentation code and pure interpolation tests to `shellumi-ui`. Use semantic theme colors and shared geometry. Keep the API independent of storage, vaults, network clients and application state. This example shows the shape of a helper for a decorative background. Use the existing `selection` helper for selection changes.

```rust
use gpui::{Animation, AnimationExt, AnyElement, Div, ElementId, Hsla, IntoElement, Styled};
use std::time::Duration;

fn reveal_tint(
    decoration: Div,
    id: impl Into<ElementId>,
    color: Hsla,
    enabled: bool,
    duration: Duration,
) -> AnyElement {
    if !enabled || duration.is_zero() {
        return decoration.bg(color).into_any_element();
    }
    decoration
        .with_animation(id, Animation::new(duration), move |layer, t| {
            layer.bg(color.opacity(t))
        })
        .into_any_element()
}
```

Use this only on a non-interactive decoration. Keep the label, focus ring and hit target fully visible. Pass a shared duration from within the motion module. A completed wrapper can remain mounted, so its endpoint must look identical to the disabled branch.

## Interruptions, exits and safety

- Apply the real state change immediately. An interrupted effect must never postpone cancellation, dismissal, lock, verification or navigation. Preserve validation, unsaved-change prompts and keyboard access.
- For an exit, remove the interactive element immediately. Keep only a safe visual copy in a reserved slot. In the controller, capture the current generation, schedule cleanup using the shared duration and discard stale callbacks. Dismiss A, open B, then let A's timer fire. B must remain. When disabled, skip the copy and timer. Callers gate `notice_exit` and `theme_transition` themselves.
- Keep passwords, OTPs, private keys and sensitive server output out of retained copies, animation IDs and logs. Log meaningful controller events and failures according to [logging guidance](logging.md). Never imply connection success, progress or trust through simulated motion.
- Keep live terminal, replay, SFTP, RDP and VNC canvases steady. Avoid changes to dimensions, padding or scroll offsets on each frame. Even a paint-only style change can cause GPUI to request layout. Keep the animated subtree small.

## Verify before reporting

| Check | Expected result |
| --- | --- |
| Pure helper tests | Endpoints match, values stay bounded, disabled output matches the final state, and interrupted cleanup cannot erase newer content. |
| Navigate twice, filter, refresh and scroll | One entrance per intended event. No replay on ordinary redraws, focus loss or scroll jumps. |
| Disable animations before opening and during motion | Content is immediately usable. No invisible hit targets, stale overlays or continuous frame requests. |
| Use Tab, Enter and Escape rapidly | Actions fire once. Dismissal and focus restoration work during the first frame. |
| Check light, dark, midnight and system appearance | Text stays legible throughout. Check long labels, minimum size, resizing, maximize/restore, DPI, packaged icons and platform window controls. |
| Leave the surface idle | No animation-driven redraws after a one-shot finishes or a repeating indicator disappears. |

Follow [repository instructions](../../AGENTS.md) and [testing guidance](testing.md). Add unit coverage and, where appropriate, extend an existing opt-in GPUI harness under the bounded supervisor. Run local tests only when explicitly requested. Keep native visual and live-protocol acceptance separate from compilation and CI. Record unexecuted checks as **NOT TESTED**.
