use super::*;
use gpui::{size, Bounds, StyledText, TextLayout, WindowBounds, WindowOptions};

const SHORT: &str = "Lab gateway";
const LONG: &str = "Branch gateway with a long display name that must stay on a single line";

#[derive(Default)]
struct HostGridFixture(Vec<TextLayout>);

impl Render for HostGridFixture {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        self.0.clear();
        let mut grid = div().size_full().flex().flex_wrap().items_start().gap_3();
        for (idx, name) in [SHORT, LONG].into_iter().enumerate() {
            let name_text = StyledText::new(name);
            self.0.push(name_text.layout().clone());
            grid = grid.child(
                div()
                    .w(px(302.0))
                    .h(px(64.0))
                    .border_1()
                    .p_3()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .size(px(38.0))
                            .flex_shrink_0()
                            .child(crate::ui::icon::render_icon("os_linux", false, 30.0)),
                    )
                    .child(host_grid_caption(
                        idx as i64,
                        name.into(),
                        name_text,
                        "ssh, lab".into(),
                    ))
                    .child(div().size(px(32.0)).flex_shrink_0()),
            );
        }
        grid
    }
}

pub fn verify_host_grid_labels(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(640.0), px(180.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| HostGridFixture::default()),
        )
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            assert_eq!(fixture.0.len(), 2);
            let short = &fixture.0[0];
            let first = short.position_for_index(0).expect("first host name glyph");
            let last = short
                .position_for_index(SHORT.len() - 1)
                .expect("last host name glyph, not just an ellipsis");
            assert!(last.x > first.x && last.x < short.bounds().right());
            assert_eq!(first.y, last.y);

            let long = &fixture.0[1];
            let first = long.position_for_index(0).expect("first long name glyph");
            let last = long
                .position_for_index(LONG.len() - 1)
                .expect("the long name stays intact before clipping");
            assert_eq!(first.y, last.y, "a long title must not wrap");
            assert!(last.x > first.x + px(150.0));
            window.remove_window();
        })
        .unwrap();
}

type ToolbarBounds = [[Option<Bounds<gpui::Pixels>>; 3]; 2];

#[derive(Default)]
struct InventoryToolbarFixture {
    bounds: std::rc::Rc<std::cell::RefCell<ToolbarBounds>>,
}

impl Render for InventoryToolbarFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let mut app = div().size_full().flex().flex_col();
        for (row, width) in [640.0, 320.0].into_iter().enumerate() {
            let marker = |index: usize, width: f32| {
                let all_bounds = self.bounds.clone();
                gpui::canvas(
                    move |bounds, _, _| all_bounds.borrow_mut()[row][index] = Some(bounds),
                    |_, (), _, _| {},
                )
                .w(px(width))
                .h(px(32.0))
            };
            app = app.child(div().w(px(width)).child(inventory_toolbar(
                ("test-inventory-toolbar", row),
                marker(0, 200.0),
                shellumi_ui::components::inventory_toolbar::filter_and_view(
                    marker(1, 200.0),
                    marker(2, 32.0),
                ),
            )));
        }
        app
    }
}

#[derive(Default)]
struct InspectorFooterFixture {
    bounds: std::rc::Rc<std::cell::RefCell<[Option<Bounds<gpui::Pixels>>; 6]>>,
}

impl Render for InspectorFooterFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        use crate::ui::components::inspector_shell::InspectorShell;
        use shellumi_ui::components::action_icon::ActionIcon;
        let mut root = div().size_full().flex().flex_col().gap_2();
        for (row, width) in [400.0, 220.0].into_iter().enumerate() {
            let probe = |index, button: gpui::AnyElement| {
                let recorded = self.bounds.clone();
                div()
                    .flex_shrink_0()
                    .child(button)
                    .on_children_prepainted(move |children, _, _| {
                        recorded.borrow_mut()[row * 3 + index] = children.first().copied();
                    })
                    .into_any_element()
            };
            let edit = probe(
                0,
                AppButton::with_icon(
                    "fixture-edit",
                    "Edit",
                    ButtonVariant::Secondary,
                    ActionIcon::Edit,
                )
                .into_any_element(),
            );
            let connect = probe(
                1,
                AppButton::with_icon(
                    "fixture-connect",
                    "Connect Desktop",
                    ButtonVariant::Primary,
                    ActionIcon::Play,
                )
                .into_any_element(),
            );
            let recorded = self.bounds.clone();
            root = root.child(
                div()
                    .w(px(width))
                    .child(InspectorShell::footer_actions(
                        [edit, connect],
                        Some(
                            InspectorShell::trash("fixture-trash", "Delete Host")
                                .into_any_element(),
                        ),
                    ))
                    .on_children_prepainted(move |children, _, _| {
                        recorded.borrow_mut()[row * 3 + 2] = children.first().copied();
                    }),
            );
        }
        root
    }
}

fn verify_remote_desktop_inspector_footer(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(600.0), px(240.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| InspectorFooterFixture::default()),
        )
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            let [edit, connect, footer, narrow_edit, narrow_connect, narrow_footer] =
                fixture.bounds.borrow().map(Option::unwrap);
            for (edit, connect, footer) in [
                (edit, connect, footer),
                (narrow_edit, narrow_connect, narrow_footer),
            ] {
                for button in [edit, connect] {
                    assert!(button.left() >= footer.left() && button.right() <= footer.right());
                    assert!(button.top() >= footer.top() && button.bottom() <= footer.bottom());
                    assert!(button.size.width > px(0.0) && button.size.height > px(0.0));
                }
                assert!(edit.right() <= connect.left() || edit.bottom() <= connect.top());
            }
            println!("REMOTE_DESKTOP_INSPECTOR_EDIT_VISIBLE");
            window.remove_window();
        })
        .unwrap();
}

#[derive(Default)]
struct SnippetEmptyActionFixture {
    width: f32,
    measured: std::rc::Rc<std::cell::RefCell<Vec<Bounds<gpui::Pixels>>>>,
}

impl Render for SnippetEmptyActionFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let measured = self.measured.clone();
        div().w(px(self.width)).h(px(240.0)).flex().flex_col().child(
            shellumi_ui::components::empty_state::empty_state_with_action(
                div().size(px(24.0)),
                "No snippets yet",
                "Start with 12 read-only commands for PowerShell, CMD, Bash, and Zsh. Importing won’t run them.",
                Some(AppButton::new("fixture-starter-import", "Import starter snippets", ButtonVariant::Secondary).into_any_element()),
            )
            .on_children_prepainted(move |bounds, _, _| {
                *measured.borrow_mut() = bounds.to_vec();
            }),
        )
    }
}

fn verify_snippet_empty_action(cx: &mut App) {
    for width in [230.0, 1280.0] {
        let handle = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                        None,
                        size(px(width + 24.0), px(280.0)),
                        cx,
                    ))),
                    ..Default::default()
                },
                |_, cx| {
                    cx.new(|_| SnippetEmptyActionFixture {
                        width,
                        ..Default::default()
                    })
                },
            )
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |fixture, window, _| {
                let bounds = fixture.measured.borrow();
                assert_eq!(bounds.len(), 4);
                assert!(
                    bounds[2].size.height >= px(32.0),
                    "reserve both wrapped lines at {width}px"
                );
                assert!(
                    bounds[2].bottom() + px(8.0) <= bounds[3].top(),
                    "CTA must clear the description at {width}px"
                );
                window.remove_window();
            })
            .unwrap();
    }
    println!("SNIPPETS_EMPTY_ACTION_DOES_NOT_OVERLAP");
}

pub fn verify_inventory_toolbar_layout(cx: &mut App) {
    verify_remote_desktop_inspector_footer(cx);
    verify_snippet_empty_action(cx);
    crate::desktop::verify_snippet_card_labels(cx);
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(700.0), px(260.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| InventoryToolbarFixture::default()),
        )
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            let [[left, filter, right], [narrow_left, narrow_filter, narrow_right]] =
                fixture.bounds.borrow().map(|row| row.map(Option::unwrap));
            assert_eq!(left.origin.y, right.origin.y);
            assert!(left.right() + px(100.0) < filter.origin.x);
            assert_eq!(left.origin.x, narrow_left.origin.x);
            assert!(narrow_left.bottom() <= narrow_right.origin.y);
            for (filter, view) in [(filter, right), (narrow_filter, narrow_right)] {
                assert_eq!(
                    filter.origin.y, view.origin.y,
                    "keep filter and view on one row"
                );
                assert!((px(1.0)..=px(12.0)).contains(&(view.left() - filter.right())));
            }
            println!("INVENTORY_FILTER_STAYS_BESIDE_VIEW_OPTIONS");
            // The wrapped line can place its auto margin one flex gap
            // differently. Both sets of controls must hug the padded right
            // edge rather than follow the creation group to the left.
            for (controls, width) in [(right, px(640.0)), (narrow_right, px(320.0))] {
                let inset = width - controls.right();
                assert!(
                    (px(16.0)..=px(32.0)).contains(&inset),
                    "right controls should align within one gap of the 24px padding: {inset:?}"
                );
            }
            window.remove_window();
        })
        .unwrap();
}

/// Exercise focus routing through the actual desktop root and palette elements.
pub fn verify_command_palette_keyboard(cx: &mut App) {
    use gpui::{KeyBinding, Keystroke};
    let shortcut = if cfg!(target_os = "macos") {
        "cmd-k"
    } else {
        "ctrl-k"
    };
    crate::text_input::bind_keys(cx);
    cx.bind_keys([KeyBinding::new(shortcut, crate::ToggleCommandPalette, None)]);
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1000.0), px(720.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    for _ in 0..3 {
        cx.update_window(handle.into(), |_, window, cx| {
            window.draw(cx).clear();
            assert!(window.dispatch_keystroke(Keystroke::parse(shortcut).unwrap(), cx));
            window.draw(cx).clear();
        })
        .unwrap();
        handle
            .update(cx, |app, window, cx| {
                let palette = app
                    .command_palette
                    .as_ref()
                    .expect("shortcut opens palette");
                assert!(palette.input.read(cx).focus_handle(cx).is_focused(window));
                assert!(palette.registry.search("toggle broadcast input").is_empty());
                assert!(palette.registry.search("split terminal").is_empty());
                assert!(!palette.registry.search("quick connect").is_empty());
            })
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| {
            assert!(window.dispatch_keystroke(Keystroke::parse("escape").unwrap(), cx));
            window.draw(cx).clear();
        })
        .unwrap();
        handle
            .update(cx, |app, window, cx| {
                assert!(app.command_palette.is_none());
                assert!(app.focus.is_focused(window));
                app.toggle_broadcast_mode(cx);
                assert!(!app.broadcast_manager.is_enabled());
            })
            .unwrap();
    }
    let quick_shortcut = if cfg!(target_os = "macos") {
        "cmd-o"
    } else {
        "ctrl-o"
    };
    cx.bind_keys([KeyBinding::new(quick_shortcut, crate::QuickConnect, None)]);
    handle
        .update(cx, |app, window, cx| {
            app.hosts = crate::HostState::Loaded(Vec::new());
            app.sidebar_collapsed = true;
            window.focus(&app.focus);
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(Keystroke::parse(quick_shortcut).unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert!(!app.quick_connect_popover_open);
            assert!(app
                .quick_connect_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window));
            app.quick_connect_input.update(cx, |input, cx| {
                input.set_value("serial:COM3@not-a-rate", cx)
            });
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        window.dispatch_keystroke(Keystroke::parse("enter").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, _, _| {
            assert!(app
                .quick_connect_error
                .as_deref()
                .is_some_and(|e| e.contains("baud rate")));
            assert!(app.page.is_none() && app.active_tab_idx.is_none() && app.tabs.is_empty());
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.dispatch_keystroke(Keystroke::parse("escape").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert!(app.focus.is_focused(window));
            assert!(app.quick_connect_error.is_none());
            app.quick_connect_input
                .update(cx, |input, cx| input.set_value("", cx));
        })
        .unwrap();
    // Exercise the anchored popup on an actual narrow Hosts window, including
    // keyboard submit/error retention and Escape dismissal.
    let compact = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(700.0), px(720.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    compact
        .update(cx, |app, window, cx| {
            app.hosts = crate::HostState::Loaded(Vec::new());
            assert!(app.quick_connect_is_compact(window));
            cx.notify();
        })
        .unwrap();
    cx.update_window(compact.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(Keystroke::parse(quick_shortcut).unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    compact
        .update(cx, |app, window, cx| {
            assert!(app.quick_connect_popover_open);
            assert!(app
                .quick_connect_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window));
            app.quick_connect_input.update(cx, |input, cx| {
                input.set_value("serial:COM3@not-a-rate", cx);
            });
        })
        .unwrap();
    cx.update_window(compact.into(), |_, window, cx| {
        window.draw(cx).clear();
        window.dispatch_keystroke(Keystroke::parse("enter").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    compact
        .update(cx, |app, _, _| {
            assert!(app.quick_connect_popover_open && app.quick_connect_error.is_some());
        })
        .unwrap();
    cx.update_window(compact.into(), |_, window, cx| {
        window.dispatch_keystroke(Keystroke::parse("escape").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    compact
        .update(cx, |app, window, _| {
            assert!(!app.quick_connect_popover_open && app.quick_connect_error.is_none());
            assert!(app.focus.is_focused(window));
            window.remove_window();
        })
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert!(app.page.is_none() && app.active_tab_idx.is_none());
            app.hosts = crate::HostState::Loaded(Vec::new());
            app.open_command_palette(window, cx);
            app.command_palette
                .as_ref()
                .unwrap()
                .input
                .update(cx, |input, cx| {
                    input.set_value("Open Infrastructure & Cloud Manager", cx);
                });
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(Keystroke::parse("enter").unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert_eq!(app.page, Some("Integrations"));
            let modal = app
                .infra_modal
                .as_ref()
                .expect("palette command opens inventory");
            assert!(matches!(modal.active_tab, crate::InfraModalTab::Providers));
            assert!(
                modal.layout.bounds().size.width > px(300.0),
                "the palette must open the shared Infrastructure page"
            );
            app.navigate_page("Integrations", Some(window), cx);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, _, _| {
            assert_eq!(app.page, Some("Integrations"));
            let modal = app.infra_modal.as_ref().expect("sidebar opens inventory");
            assert!(matches!(modal.active_tab, crate::InfraModalTab::Managed));
            assert!(
                modal.layout.bounds().size.width > px(300.0),
                "Integrations page must render inventory"
            );
            let title = modal.header_layout[0].bounds();
            let tabs = modal.header_layout[1].bounds();
            assert!(title.size.width > px(50.0) && tabs.size.width > px(150.0));
            assert!(tabs.left() > title.right(), "tabs should follow the title");
            assert!(
                (title.center().y - tabs.center().y).abs() <= px(1.0),
                "title and tabs should share the standard header row"
            );
            println!("DISCOVERY_TABS_SHARE_HEADER_WITH_TITLE");
        })
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.open_command_palette(window, cx);
            app.command_palette
                .as_ref()
                .unwrap()
                .input
                .update(cx, |input, cx| {
                    input.set_value("Open Shell Integration Settings", cx);
                });
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(Keystroke::parse("enter").unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, _, cx| {
            assert_eq!(app.page, Some("Settings"));
            assert_eq!(
                app.desktop.settings_section,
                crate::SHELL_INTEGRATION_SETTINGS
            );
            assert!(app.command_palette.is_none());
            app.set_shell_integration_shell("fish", cx);
            app.update_test_prompt_input("ready for input", cx);
            assert!(app
                .shell_integration_settings
                .detected_prompt_kind
                .is_none());
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        window.dispatch_keystroke(Keystroke::parse("escape").unwrap(), cx);
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, _| {
            assert_eq!(app.page, Some("Settings"));
            assert_eq!(app.shell_integration_settings.selected_shell, "fish");
            println!("SHELL_INTEGRATION_RENDERED_IN_SETTINGS");
            window.remove_window();
        })
        .unwrap();

    verify_compact_settings_pages(cx);
}

fn verify_compact_settings_pages(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(700.0), px(490.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    let toggle = handle
        .update(cx, |app, window, cx| {
            app.navigate_page("About", Some(window), cx);
            assert_eq!(
                app.workspace_sidebar_width(),
                crate::theme::MacTheme::SIDEBAR_WIDTH
            );
            app.desktop.about_license_index = 2;
            app.sidebar_toggle_focus.clone()
        })
        .unwrap();
    for expected_width in [
        crate::theme::MacTheme::SIDEBAR_RAIL_WIDTH,
        crate::theme::MacTheme::SIDEBAR_WIDTH,
    ] {
        cx.update_window(handle.into(), |_, window, cx| {
            window.draw(cx).clear();
            window.focus(&toggle);
            window.draw(cx).clear();
            assert!(window.dispatch_keystroke(gpui::Keystroke::parse("space").unwrap(), cx));
            window.draw(cx).clear();
        })
        .unwrap();
        handle
            .update(cx, |app, _, _| {
                assert_eq!(app.workspace_sidebar_width(), expected_width);
                let summary = app.desktop.about_summary_layout.bounds();
                assert!(
                    summary.size.width >= px(150.0)
                        && summary.size.height >= px(40.0)
                        && summary.size.height <= px(132.0),
                    "About title, description and build must wrap normally beside the logo: {summary:?}"
                );
            })
            .unwrap();
    }
    handle
        .update(cx, |app, _, cx| {
            app.page = Some("SFTP Files");
            app.toggle_sidebar_collapsed(cx);
            assert_eq!(app.workspace_sidebar_width(), 0.0);
            app.page = Some("Settings");
            assert_eq!(
                app.workspace_sidebar_width(),
                crate::theme::MacTheme::SIDEBAR_WIDTH
            );
            println!("CHROME_SIDEBAR_SWITCHES_BETWEEN_RAIL_AND_FULL_WIDTH");
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    println!("ABOUT_SUMMARY_REMAINS_READABLE_IN_BOTH_SIDEBAR_MODES");
    let closed_layout = handle
        .update(cx, |app, _, cx| {
            let bounds = app.desktop.about_license_layout.bounds();
            assert!(bounds.size.width > px(100.0) && bounds.size.height > px(30.0));
            app.desktop.about_license_menu = true;
            cx.notify();
            bounds
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert_eq!(app.page, Some("Settings"));
            assert_eq!(app.desktop.settings_section, "About Shellumi");
            assert_eq!(
                app.desktop.about_license_layout.bounds(),
                closed_layout,
                "opening the license menu must not move or resize the license text"
            );
            println!("ABOUT_LICENSE_MENU_DOES_NOT_REFLOW_SETTINGS");
            app.navigate_page("What's New", Some(window), cx);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.navigate_page("About", Some(window), cx);
            assert_eq!(app.desktop.settings_section, "About Shellumi");
            assert!(!app.desktop.about_license_menu);
            app.navigate_page(crate::SHELL_INTEGRATION_SETTINGS, Some(window), cx);
            app.set_shell_integration_shell("bash", cx);
            app.shell_integration_settings.show_hook_preview = true;
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, _window, _| {
            assert_eq!(app.page, Some("Settings"));
            assert_eq!(
                app.desktop.settings_section,
                crate::SHELL_INTEGRATION_SETTINGS
            );
            assert_eq!(app.shell_integration_settings.selected_shell, "bash");
            assert!(app.shell_integration_settings.show_hook_preview);
            let suggestions = app.desktop.shell_completion_layout.bounds();
            let rows = app.shell_integration_settings.autocomplete_results.len();
            assert!(rows > 1);
            assert!(
                suggestions.size.width > px(170.0)
                    && suggestions.size.height > px(30.0)
                    && suggestions.size.height <= px(100.0 * rows as f32),
                "autocomplete must render below the hook preview with readable rows: {suggestions:?}"
            );
            println!("ABOUT_AND_SHELL_INTEGRATION_RENDER_AT_NARROW_WIDTH");
        })
        .unwrap();

    handle
        .update(cx, |app, window, cx| {
            let update =
                shellumi_core::update::update_for_version("9.0.0").expect("supported CI package");
            app.desktop.settings_section = "Updates";
            app.desktop.update_result = Some(Ok(Some(update)));
            app.open_update_dialog(window, cx);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert!(app.desktop.update_dialog_open);
            // This fixture exercises rendering and postponement only. The
            // actual installation entry points must reverify any staged path.
            app.desktop.update_staged = Some(Ok(std::path::PathBuf::from("fixture-only")));
            app.dismiss_update_dialog(window, cx);
            assert!(!app.desktop.update_dialog_open);
            assert!(matches!(app.desktop.update_staged, Some(Ok(_))));
            app.open_update_dialog(window, cx);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, _| {
            assert!(app.desktop.update_dialog_open);
            assert!(matches!(app.desktop.update_staged, Some(Ok(_))));
            println!("UPDATER_READY_DIALOG_REOPENS_WITH_STAGED_PACKAGE");
            window.remove_window();
        })
        .unwrap();
}

/// Exercise the production Session Logs route at a narrow width with a
/// synthetic recording. The fixture never opens a vault or log file.
pub fn verify_session_logs_inventory(cx: &mut App) {
    crate::terminal_fonts::verify_bundled_prompt_glyphs(cx);
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(560.0), px(760.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            app.navigate_page("Session Logs", Some(window), cx);
            assert!(app.session_replay_modal.is_none(), "locked/absent vault");
            app.session_replay_modal = Some(crate::SessionReplayModalState {
                modal_instance_id: 1,
                active_tab: crate::SessionReplayTab::RecordingsList,
                recordings: Vec::new(),
                selected_recording_id: None,
                current_recording: None,
                playback_engine: None,
                replay_terminal: None,
                replay_generation: 0,
                screen_output_buffer: String::new(),
                status_notification: None,
                list_loading: false,
            });
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    for list in [false, true] {
        handle
            .update(cx, |app, _, cx| {
                let viewer = app.session_replay_modal.as_mut().unwrap();
                viewer.recordings = vec![shellumi_core::SessionRecordingSummary {
                    id: "recording-fixture".to_owned(),
                    session_id: "session-fixture".to_owned(),
                    host_id: None,
                    title: LONG.to_owned(),
                    duration_secs: 12.0,
                    event_count: 3,
                    byte_size: 42,
                    recorded_at: "2026-12-08T07:00:00Z".to_owned(),
                }];
                app.set_inventory_list(
                    crate::app_appearance::InventorySection::Recordings,
                    list,
                    cx,
                );
            })
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
    }

    handle
        .update(cx, |app, window, cx| {
            let viewer = app.session_replay_modal.as_mut().unwrap();
            viewer.active_tab = crate::SessionReplayTab::ReplayPlayer;
            viewer.selected_recording_id = Some("recording-fixture".into());
            const CAST: &str = concat!(
                "{\"version\":2,\"width\":32,\"height\":7}\n",
                "[0,\"o\",\"ready\"]\n",
                "[4,\"o\",\" \\u001b[32mstarted\"]\n",
                "[12,\"o\",\" done\"]\n",
            );
            let mut engine = crate::CastPlaybackEngine::from_asciicast_v2(CAST).unwrap();
            viewer.replay_terminal = Some(crate::actions::recordings::rebuild_replay_terminal(
                CAST,
                &engine.seek(0.0),
            ));
            engine.play();
            viewer.playback_engine = Some(engine);
            viewer.current_recording = Some(crate::SessionRecordingRecord {
                id: "recording-fixture".to_owned(),
                session_id: "session-fixture".to_owned(),
                host_id: None,
                title: LONG.to_owned(),
                duration_secs: 12.0,
                event_count: 3,
                byte_size: CAST.len(),
                cast_data: CAST.to_owned(),
                recorded_at: "2026-12-08T07:00:00Z".to_owned(),
                created_at: "2026-12-08T07:00:00Z".to_owned(),
            });
            viewer.screen_output_buffer = "Only visible in replay".into();
            window.focus(&app.focus);
            cx.notify();
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, _| {
            let height = app.replay_screen_scroll.bounds().size.height;
            let viewport = window.viewport_size().height;
            assert!(
                height > viewport * 0.48,
                "replay terminal did not fill the view: {height:?}"
            );
            window.focus(&app.replay_timeline_focus);
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse("right").unwrap(), cx));
    })
    .unwrap();
    handle
        .update(cx, |app, _, _| {
            let viewer = app.session_replay_modal.as_ref().unwrap();
            assert_eq!(
                viewer.playback_engine.as_ref().unwrap().current_time_secs(),
                5.0
            );
            assert_eq!(
                viewer.playback_engine.as_ref().unwrap().status(),
                shellumi_core::PlaybackStatus::Playing
            );
            assert!(viewer.screen_output_buffer.contains("started"));
        })
        .unwrap();

    cx.update_window(handle.into(), |_, window, cx| {
        window.draw(cx).clear();
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse("escape").unwrap(), cx));
        window.draw(cx).clear();
    })
    .unwrap();
    handle
        .update(cx, |app, window, _| {
            assert_eq!(app.page, Some("Session Logs"));
            assert!(app.desktop.recordings_list);
            let viewer = app.session_replay_modal.as_ref().unwrap();
            assert_eq!(viewer.active_tab, crate::SessionReplayTab::RecordingsList);
            assert!(viewer.selected_recording_id.is_none());
            assert!(viewer.screen_output_buffer.is_empty());
            assert_eq!(viewer.recordings.len(), 1);
            assert_eq!(viewer.replay_generation, 2);
            window.remove_window();
        })
        .unwrap();
}

type InspectorDockBounds = [Option<Bounds<gpui::Pixels>>; 3];

#[derive(Default)]
struct InspectorDockFixture {
    bounds: std::rc::Rc<std::cell::RefCell<InspectorDockBounds>>,
}

impl Render for InspectorDockFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        use shellumi_ui::components::inspector_shell::InspectorShell;
        let marker = |index| {
            let slots = self.bounds.clone();
            gpui::canvas(
                move |bounds, _, _| slots.borrow_mut()[index] = Some(bounds),
                |_, (), _, _| {},
            )
            .size_full()
        };
        div()
            .w(px(700.0))
            .h(px(290.0))
            .flex()
            .child(div().flex_1().min_w_0().child(marker(0)))
            .child(InspectorShell::dock(
                Some(320.0),
                InspectorShell::new(
                    div().h(px(38.0)),
                    div().h(px(800.0)),
                    Some(InspectorShell::footer(
                        div().w(px(40.0)).h(px(25.0)).child(marker(2)),
                        None::<gpui::Div>,
                        None,
                    )),
                    Some(320.0),
                )
                .child(div().absolute().inset_0().child(marker(1)))
                .relative(),
            ))
    }
}

fn verify_inspector_dock_layout(cx: &mut App) {
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(760.0), px(360.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |_, cx| cx.new(|_| InspectorDockFixture::default()),
        )
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            let [inventory, panel, footer] = fixture.bounds.borrow().map(Option::unwrap);
            assert_eq!(inventory.size.width, px(380.0));
            assert!((panel.origin.x - inventory.right()).abs() <= px(1.0));
            assert!(panel.size.width <= px(320.0));
            assert!(footer.bottom() <= panel.bottom());
            assert!(footer.origin.y > panel.bottom() - px(45.0));
            window.remove_window();
        })
        .unwrap();
}

#[derive(Default)]
struct InlineInspectorPickerFixture {
    bounds: std::rc::Rc<std::cell::RefCell<InspectorDockBounds>>,
}

impl Render for InlineInspectorPickerFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let marker = |index| {
            let slots = self.bounds.clone();
            gpui::canvas(
                move |bounds, _, _| slots.borrow_mut()[index] = Some(bounds),
                |_, (), _, _| {},
            )
            .w_full()
            .h(px(25.0))
        };
        div()
            .w(px(320.0))
            .flex()
            .flex_col()
            .child(shellumi_ui::components::form::inline_picker(
                marker(0),
                Some(div().id("inline-inspector-picker-test").child(marker(1))),
            ))
            .child(marker(2))
    }
}

fn verify_inline_inspector_picker_layout(cx: &mut App) {
    let handle = cx
        .open_window(WindowOptions::default(), |_, cx| {
            cx.new(|_| InlineInspectorPickerFixture::default())
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |fixture, window, _| {
            let [trigger, list, next_field] = fixture.bounds.borrow().map(Option::unwrap);
            assert!(list.top() >= trigger.bottom());
            assert!(list.left() >= trigger.left() && list.right() <= trigger.right());
            assert!(next_field.top() >= list.bottom());
            window.remove_window();
        })
        .unwrap();
}

/// Exercises actual editor openers and the shared Back/Cancel and sidebar commands.
pub fn verify_inventory_editor_discard(cx: &mut gpui::AsyncApp) {
    use crate::ui::inspector::{InspectorMode, InspectorTarget, NavigationRequest};
    let handle = cx
        .update(|cx| {
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                        None,
                        size(px(780.0), px(580.0)),
                        cx,
                    ))),
                    ..Default::default()
                },
                |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
            )
            .unwrap()
        })
        .unwrap();
    type Field = fn(&Shellumi) -> gpui::Entity<crate::TextInput>;
    handle
        .update(cx, |app, _, _| {
            app.active_vault_keys.insert(
                app.active_vault_id.clone(),
                shellumi_core::VaultKey::from_bytes([17; 32]),
            );
        })
        .unwrap();
    let forms: [(InspectorTarget, Field); 9] = [
        (InspectorTarget::Host(None), |app| {
            app.form.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::Group(None), |app| {
            app.group_inspector.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::Snippet(None), |app| {
            app.snippet_form.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::SnippetPackage(None), |app| {
            app.desktop.package_editor.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::Tunnel(None), |app| {
            app.tunnel_form.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::Workspace(None), |app| {
            app.workspace_form.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::Vault(None), |app| {
            app.vault_form.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::Provider(None), |app| {
            app.provider_form.as_ref().unwrap().name.clone()
        }),
        (InspectorTarget::TeamMember(None), |app| {
            app.team_form.as_ref().unwrap().email.clone()
        }),
    ];
    for (target, field) in forms {
        let previous = handle
            .update(cx, |app, window, cx| {
                app.hosts = crate::HostState::Loaded(Vec::new());
                app.navigate_page("Hosts", Some(window), cx);
                app.open_snippet_inspector_mode(None, InspectorMode::Create, cx);
                let name = app.snippet_form.as_ref().unwrap().name.clone();
                name.update(cx, |input, cx| input.set_value("Old edited snippet", cx));
                name
            })
            .unwrap();
        let active_field = handle
            .update(cx, |app, window, cx| {
                assert!(app.inspector_coordinator.is_dirty());
                app.apply_navigation_request(
                    NavigationRequest::SwitchTarget(target.clone(), InspectorMode::Create),
                    Some(window),
                    cx,
                );
                assert!(app.inspector_coordinator.is_guard_active());
                app.inspector_confirm_discard(Some(window), cx);
                assert_eq!(app.inspector_coordinator.active().unwrap().target, target);
                assert!(!app.inspector_coordinator.is_dirty());
                let active = field(app);
                // A stale text event must not dirty even a subsequent draft of the same type.
                previous.update(cx, |input, cx| input.set_value("Retired input", cx));
                // These events notify GPUI but do not change the draft's values.
                let value = active.read(cx).value().to_owned();
                active.update(cx, |input, cx| {
                    input.set_value(&value, cx);
                    input.set_error(true, cx);
                });
                active
            })
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |app, window, cx| {
                assert!(!app.inspector_coordinator.is_dirty());
                app.inspector_back(cx);
                assert!(!app.inspector_coordinator.is_guard_active());
                assert!(!app.inspector_coordinator.is_open());
                app.apply_navigation_request(
                    NavigationRequest::SwitchTarget(target.clone(), InspectorMode::Create),
                    Some(window),
                    cx,
                );
                assert_ne!(field(app), active_field);
                field(app).update(cx, |input, cx| input.set_value("User edit", cx));
            })
            .unwrap();
        handle
            .update(cx, |app, window, cx| {
                assert!(app.inspector_coordinator.is_dirty());
                app.navigate_page("Snippets", Some(window), cx);
                assert!(app.inspector_coordinator.is_guard_active());
                assert_eq!(app.page, None);
                app.inspector_coordinator.cancel_guard();
                assert_eq!(field(app).read(cx).value(), "User edit");
                app.navigate_page("Snippets", Some(window), cx);
                app.inspector_confirm_discard(Some(window), cx);
                assert_eq!(app.page, Some("Snippets"));
                assert!(!app.inspector_coordinator.is_open());
            })
            .unwrap();
    }
    handle
        .update(cx, |app, window, cx| {
            use shellumi_core::snippet::{SnippetCompatibility, SnippetPackageRecord};
            let name = "Fixture package".to_owned();
            app.snippet_package_specs.push(SnippetPackageRecord {
                name: name.clone(),
                compatibility: SnippetCompatibility::default(),
            });
            app.open_package_inspector(Some(name.clone()), InspectorMode::View, cx);
            assert_eq!(
                app.inspector_coordinator.active().unwrap().mode,
                InspectorMode::View
            );
            assert_eq!(app.desktop.snippet_package.as_deref(), Some(name.as_str()));
            app.open_package_inspector(Some(name.clone()), InspectorMode::Edit, cx);
            assert_eq!(
                app.inspector_coordinator.active().unwrap().mode,
                InspectorMode::Edit
            );
            assert_eq!(
                app.desktop
                    .package_editor
                    .as_ref()
                    .unwrap()
                    .name
                    .read(cx)
                    .value(),
                name
            );
            app.inspector_back(cx);
            assert_eq!(
                app.inspector_coordinator.active().unwrap().mode,
                InspectorMode::View
            );
            app.inspector_back(cx);
            println!("SNIPPET_PACKAGE_INSPECTOR_CREATE_EDIT");
            app.inspector_new_child_group("Fixture parent", cx);
            assert_eq!(
                app.group_inspector
                    .as_ref()
                    .unwrap()
                    .parent_group
                    .read(cx)
                    .value(),
                "Fixture parent"
            );
            app.inspector_back(cx);
            assert!(!app.inspector_coordinator.is_guard_active());
            app.open_captured_workspace_draft(
                "Captured fixture".into(),
                "vertical".into(),
                Vec::new(),
                cx,
            );
            app.inspector_back(cx);
            assert!(!app.inspector_coordinator.is_guard_active());
            window.remove_window();
        })
        .unwrap();
}

/// Verify the key-review entry point is inside the new identity inspector
/// and cannot silently replace an edited identity draft.
pub fn verify_new_identity_ssh_key_review(cx: &mut App) {
    verify_inspector_dock_layout(cx);
    verify_inline_inspector_picker_layout(cx);
    use crate::ui::inspector::coordinator::InspectorMode;
    let handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(720.0), px(580.0)),
                    cx,
                ))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Shellumi::new(None, window, cx)),
        )
        .unwrap();
    let closed_input = handle
        .update(cx, |app, _, cx| {
            app.page = Some("Keychain");
            app.hosts = crate::HostState::Loaded(Vec::new());
            app.open_identity_inspector_mode(None, InspectorMode::Create, cx);
            let draft = app.identity_modal.as_ref().unwrap();
            let field = draft.password.clone();
            field.update(cx, |input, cx| input.toggle_masked(cx));
            field
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            assert!(
                !app.inspector_coordinator.is_dirty(),
                "focus and password visibility leave a blank draft clean"
            );
            // The header Back and footer Cancel both use this command.
            app.inspector_back(cx);
            assert!(!app.inspector_coordinator.is_open());
            assert!(!app.inspector_coordinator.is_guard_active());
            assert!(app.identity_modal.is_none());

            app.open_identity_inspector_mode(None, InspectorMode::Create, cx);
            closed_input.update(cx, |input, cx| input.set_value("stale fixture", cx));
        })
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            assert!(!app.inspector_coordinator.is_dirty());
            app.inspector_back(cx);
            assert!(!app.inspector_coordinator.is_open());
            assert!(!app.inspector_coordinator.is_guard_active());
            assert!(app.identity_modal.is_none());

            app.open_identity_inspector_mode(None, InspectorMode::Create, cx);
            let name = app.identity_modal.as_ref().unwrap().name.clone();
            name.update(cx, |input, cx| input.set_value("Unsubmitted identity", cx));
        })
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            // Back reconciles the draft before pending GPUI notifications flush.
            app.inspector_back(cx);
            assert!(app.inspector_coordinator.is_guard_active());
            app.inspector_coordinator.cancel_guard();
            let name = &app.identity_modal.as_ref().unwrap().name;
            assert_eq!(name.read(cx).value(), "Unsubmitted identity");
            app.inspector_back(cx);
            app.inspector_confirm_discard(None, cx);
            assert!(!app.inspector_coordinator.is_open());
            assert!(app.identity_modal.is_none());
        })
        .unwrap();
    handle
        .update(cx, |app, _, cx| {
            app.page = Some("Keychain");
            app.hosts = crate::HostState::Loaded(Vec::new());
            app.open_identity_inspector_mode(None, InspectorMode::Create, cx);
            assert!(app.render_identity_key_review(cx).is_none());
            assert_eq!(
                app.identity_modal.as_ref().unwrap().method,
                Some(crate::InspectorIdentityMethod::Password),
                "a new identity starts with one explicit credential type",
            );
            app.identity_modal.as_mut().unwrap().method = Some(crate::InspectorIdentityMethod::Key);
            assert!(app.render_identity_key_review(cx).is_some());
        })
        .unwrap();
    cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
        .unwrap();
    handle
        .update(cx, |app, window, cx| {
            assert!(
                !shellumi_ui::density::is_compact(),
                "desktop density must not leak from Inspector painting"
            );
            let name = app.identity_modal.as_ref().unwrap().name.clone();
            name.update(cx, |input, cx| input.set_value("Unsubmitted identity", cx));
            app.inspector_mark_dirty(cx);
            assert!(
                app.render_identity_key_review(cx).is_some(),
                "a dirty key draft keeps the detected-key action visible but disabled"
            );
            assert!(app.inspector_coordinator.is_dirty());
            window.remove_window();
        })
        .unwrap();
}

struct AlertHitboxProbe<E> {
    dialog: E,
    hitbox: std::rc::Rc<std::cell::RefCell<Option<gpui::Hitbox>>>,
}

impl<E: gpui::Element<PrepaintState = Option<gpui::Hitbox>>> IntoElement for AlertHitboxProbe<E> {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl<E: gpui::Element<PrepaintState = Option<gpui::Hitbox>>> gpui::Element for AlertHitboxProbe<E> {
    type RequestLayoutState = <E as gpui::Element>::RequestLayoutState;
    type PrepaintState = <E as gpui::Element>::PrepaintState;

    fn id(&self) -> Option<gpui::ElementId> {
        gpui::Element::id(&self.dialog)
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        self.dialog.source_location()
    }

    fn request_layout(
        &mut self,
        id: Option<&gpui::GlobalElementId>,
        inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (gpui::LayoutId, Self::RequestLayoutState) {
        self.dialog.request_layout(id, inspector_id, window, cx)
    }

    fn prepaint(
        &mut self,
        id: Option<&gpui::GlobalElementId>,
        inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<gpui::Pixels>,
        layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let hitbox = self
            .dialog
            .prepaint(id, inspector_id, bounds, layout, window, cx);
        self.hitbox.replace(hitbox.clone());
        hitbox
    }

    fn paint(
        &mut self,
        id: Option<&gpui::GlobalElementId>,
        inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<gpui::Pixels>,
        layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.dialog
            .paint(id, inspector_id, bounds, layout, prepaint, window, cx);
    }
}

#[derive(Clone, Copy)]
enum BlockingOverlay {
    Unsaved,
    Delete,
    SidePanel,
}

struct AlertHitboxFixture {
    overlay: BlockingOverlay,
    hitbox: std::rc::Rc<std::cell::RefCell<Option<gpui::Hitbox>>>,
}

impl Render for AlertHitboxFixture {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let root = div()
            .relative()
            .size_full()
            .child(div().id("underlying-input-target").size_full());
        let hitbox = self.hitbox.clone();
        if matches!(self.overlay, BlockingOverlay::SidePanel) {
            return root.child(AlertHitboxProbe {
                dialog: shellumi_ui::components::side_panel::overlay("side-panel-hit-test", 740.0),
                hitbox,
            });
        }
        let delete = matches!(self.overlay, BlockingOverlay::Delete);
        let button = AppButton::new(
            "modal-action",
            if delete { "Cancel" } else { "Discard" },
            ButtonVariant::Secondary,
        );
        let dialog = if delete {
            shellumi_ui::components::safety_alert::delete_confirmation_dialog(
                "host",
                "Fixture",
                div().child("Delete"),
                button,
            )
        } else {
            shellumi_ui::components::safety_alert::unsaved_changes_guard_dialog(
                "New Host",
                div().child("Keep Editing"),
                button,
                div().child("Save"),
            )
        };
        root.child(AlertHitboxProbe { dialog, hitbox })
    }
}

/// Inspect the engine's actual blocking hitbox, not only a dialog's appearance.
pub fn verify_alert_blocks_underlying_clicks(cx: &mut App) {
    for overlay in [
        BlockingOverlay::Unsaved,
        BlockingOverlay::Delete,
        BlockingOverlay::SidePanel,
    ] {
        let handle = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                        None,
                        size(px(740.0), px(490.0)),
                        cx,
                    ))),
                    ..Default::default()
                },
                |_, cx| {
                    cx.new(|_| AlertHitboxFixture {
                        overlay,
                        hitbox: Default::default(),
                    })
                },
            )
            .unwrap();
        cx.update_window(handle.into(), |_, window, cx| window.draw(cx).clear())
            .unwrap();
        handle
            .update(cx, |fixture, window, _| {
                let hitbox = fixture.hitbox.borrow();
                let hitbox = hitbox
                    .as_ref()
                    .expect("overlay backdrop must participate in hit testing");
                assert_eq!(hitbox.behavior, gpui::HitboxBehavior::BlockMouse);
                if matches!(overlay, BlockingOverlay::SidePanel) {
                    assert!(hitbox.bounds.left() > window.viewport_size().width * 0.5);
                    assert!(hitbox.bounds.right() <= window.viewport_size().width);
                    assert!(hitbox.bounds.size.height > window.viewport_size().height * 0.8);
                } else {
                    assert_eq!(hitbox.bounds.origin, gpui::point(px(0.0), px(0.0)));
                    assert_eq!(hitbox.bounds.size, window.viewport_size());
                }
                window.remove_window();
            })
            .unwrap();
    }
}
