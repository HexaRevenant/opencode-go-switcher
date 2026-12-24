//! Native Win32 window for the local-only Windows desktop application.
//!
//! Standard user32/GDI controls, keyboard tab navigation, native masked
//! password input, an explicit default-safe confirmation, and six always
//! visible per-client outcome rows are provided without GTK or additional
//! crates. All window procedures catch unwind boundaries defensively.

use super::model::{
    ApplyDispatch, DesktopModel, DesktopStore, DispatchOutcome, Effects, FocusTarget,
    SystemApplyDispatch, CLIENT_NAMES, WINDOW_TITLE,
};
use crate::store::WindowsCredentialStore;
use std::cell::RefCell;
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetDC, GetDeviceCaps, GetStockObject, GetSysColorBrush,
    ReleaseDC, UpdateWindow, COLOR_BTNFACE, DEFAULT_GUI_FONT, HFONT, LOGPIXELSX,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{SetScrollInfo, EM_SETLIMITTEXT};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowTextLengthW,
    GetWindowTextW, IsDialogMessageW, IsWindow, KillTimer, LoadCursorW, LoadImageW, MessageBoxW,
    MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetTimer,
    SetWindowLongPtrW, SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage,
    BN_CLICKED, BS_GROUPBOX, BS_PUSHBUTTON, EN_CHANGE, GWLP_USERDATA, GWL_EXSTYLE, GWL_STYLE,
    ICON_BIG, ICON_SMALL, IDC_ARROW, IMAGE_ICON, LBN_SELCHANGE, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY,
    LB_ADDSTRING, LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, LR_DEFAULTCOLOR, MB_DEFBUTTON2,
    MB_ICONWARNING, MB_YESNO, MINMAXINFO, MSG, NONCLIENTMETRICSW, SBS_VERT, SB_BOTTOM, SB_CTL,
    SB_LINEDOWN, SB_LINEUP, SB_PAGEDOWN, SB_PAGEUP, SB_THUMBPOSITION, SB_THUMBTRACK, SB_TOP,
    SCROLLINFO, SC_CLOSE, SIF_PAGE, SIF_POS, SIF_RANGE, SM_CXICON, SM_CXSMICON, SM_CXVSCROLL,
    SM_CYICON, SM_CYSMICON, SPI_GETNONCLIENTMETRICS, SPI_GETWORKAREA, SW_HIDE, SW_SHOW, WM_CLOSE,
    WM_COMMAND, WM_DESTROY, WM_GETMINMAXINFO, WM_MOUSEWHEEL, WM_NCDESTROY, WM_SETFOCUS, WM_SETFONT,
    WM_SETICON, WM_SIZE, WM_SYSCOMMAND, WM_TIMER, WM_VSCROLL, WNDCLASSEXW, WS_BORDER, WS_CHILD,
    WS_CLIPCHILDREN, WS_EX_APPWINDOW, WS_EX_CONTROLPARENT, WS_OVERLAPPEDWINDOW, WS_TABSTOP,
    WS_VISIBLE, WS_VSCROLL,
};
use zeroize::Zeroize;

pub const MIN_CLIENT_WIDTH: i32 = 960;
pub const MIN_CLIENT_HEIGHT: i32 = 680;
pub const DEFAULT_CLIENT_WIDTH: i32 = 1160;
pub const DEFAULT_CLIENT_HEIGHT: i32 = 780;

pub const ID_NAME_EDIT: i32 = 101;
pub const ID_TOKEN_EDIT: i32 = 102;
pub const ID_ADD_BUTTON: i32 = 103;
pub const ID_ACCOUNT_LIST: i32 = 104;
pub const ID_RENAME_EDIT: i32 = 105;
pub const ID_RENAME_BUTTON: i32 = 106;
pub const ID_UPDATE_BUTTON: i32 = 107;
pub const ID_APPLY_BUTTON: i32 = 108;
pub const ID_RETRY_BUTTON: i32 = 109;
pub const ID_FEEDBACK: i32 = 110;
pub const ID_RESULT_SUMMARY: i32 = 111;
pub const ID_RESULT_DETAIL: i32 = 112;
pub const ID_RESULT_RESTART: i32 = 113;
pub const ID_EMPTY_NOTE: i32 = 114;
pub const ID_BANNER: i32 = 115;
pub const ID_ACTIVE_SUMMARY: i32 = 116;
pub const ID_FORM_MESSAGE: i32 = 117;
pub const ID_SCROLL_BAR: i32 = 118;

pub const CLOSE_BLOCKED_TEXT: &str =
    "Update in progress — wait for the result before closing this window.";
const CONFIRM_CLOSE_BLOCKED_TEXT: &str =
    "Confirm or cancel the open dialog before closing this window.";

const TIMER_ID: usize = 1;
const CLASS_NAME: &str = "OpenCodeGoSwitcherLocalWindow";
const STORE_READY_TEXT: &str = "Saved accounts live in Windows Credential Manager for this Windows user only. This window updates only this Windows PC; no other computers are contacted.";
const EMPTY_ACCOUNTS_TEXT: &str =
    "No saved accounts yet. Enter an account name and token above, then click Add account.";
const SUBTITLE_TEXT: &str = "Update the saved OpenCode Go token on this Windows PC for Pi, Gentle Shell, Hermes, OpenCode, and Rune. Token Bar is Linux-only and not applicable on Windows. No other computers are contacted.";
const TOKEN_NOTE_TEXT: &str =
    "Token stays masked and is never shown in titles, messages, or results.";
const UPDATE_NOTE_TEXT: &str = "Update selected token uses the Token (masked) field above. Clear Account name first to avoid overwriting a new account.";
const NO_RESULTS_SUMMARY: &str = "No results yet.";
const NO_RESULTS_DETAIL: &str = "Apply the selected saved account to update Pi, Gentle Shell, Hermes, OpenCode, and Rune on this Windows PC only. Token Bar is Linux-only and not applicable on Windows.";
const NO_RESULT_ROW: &str = "No result yet.";
const WAITING_ROW: &str = "Waiting for result…";
const CONFIRM_TITLE: &str = "Confirm local update";

#[derive(Clone, Copy)]
pub struct RowLayout {
    pub row: RECT,
    pub client: RECT,
    pub outcome: RECT,
}

#[derive(Clone)]
pub struct Layout {
    pub banner: RECT,
    pub retry_button: RECT,
    pub header: RECT,
    pub subtitle: RECT,
    pub add_group: RECT,
    pub name_label: RECT,
    pub name_edit: RECT,
    pub token_label: RECT,
    pub token_edit: RECT,
    pub token_note: RECT,
    pub form_message: RECT,
    pub add_button: RECT,
    pub accounts_group: RECT,
    pub active_summary: RECT,
    pub empty_note: RECT,
    pub account_list: RECT,
    pub actions_group: RECT,
    pub rename_label: RECT,
    pub rename_edit: RECT,
    pub rename_button: RECT,
    pub update_note: RECT,
    pub update_button: RECT,
    pub results_group: RECT,
    pub result_summary: RECT,
    pub result_detail: RECT,
    pub result_header_client: RECT,
    pub result_header_outcome: RECT,
    pub result_rows: [RowLayout; 6],
    pub result_restart: RECT,
    pub feedback: RECT,
    pub apply_button: RECT,
}

fn rect(left: i32, top: i32, width: i32, height: i32) -> RECT {
    RECT {
        left,
        top,
        right: left + width.max(0),
        bottom: top + height.max(0),
    }
}

impl Layout {
    pub fn named_rects(&self) -> Vec<(&'static str, RECT)> {
        let mut rects = vec![
            ("banner", self.banner),
            ("retry_button", self.retry_button),
            ("header", self.header),
            ("subtitle", self.subtitle),
            ("add_group", self.add_group),
            ("name_label", self.name_label),
            ("name_edit", self.name_edit),
            ("token_label", self.token_label),
            ("token_edit", self.token_edit),
            ("token_note", self.token_note),
            ("form_message", self.form_message),
            ("add_button", self.add_button),
            ("accounts_group", self.accounts_group),
            ("active_summary", self.active_summary),
            ("empty_note", self.empty_note),
            ("account_list", self.account_list),
            ("actions_group", self.actions_group),
            ("rename_label", self.rename_label),
            ("rename_edit", self.rename_edit),
            ("rename_button", self.rename_button),
            ("update_note", self.update_note),
            ("update_button", self.update_button),
            ("results_group", self.results_group),
            ("result_summary", self.result_summary),
            ("result_detail", self.result_detail),
            ("result_header_client", self.result_header_client),
            ("result_header_outcome", self.result_header_outcome),
            ("result_restart", self.result_restart),
            ("feedback", self.feedback),
            ("apply_button", self.apply_button),
        ];
        for (index, row) in self.result_rows.iter().enumerate() {
            match index {
                0 => {
                    rects.push(("result_row_0", row.row));
                    rects.push(("result_client_0", row.client));
                    rects.push(("result_outcome_0", row.outcome));
                }
                1 => {
                    rects.push(("result_row_1", row.row));
                    rects.push(("result_client_1", row.client));
                    rects.push(("result_outcome_1", row.outcome));
                }
                2 => {
                    rects.push(("result_row_2", row.row));
                    rects.push(("result_client_2", row.client));
                    rects.push(("result_outcome_2", row.outcome));
                }
                3 => {
                    rects.push(("result_row_3", row.row));
                    rects.push(("result_client_3", row.client));
                    rects.push(("result_outcome_3", row.outcome));
                }
                4 => {
                    rects.push(("result_row_4", row.row));
                    rects.push(("result_client_4", row.client));
                    rects.push(("result_outcome_4", row.outcome));
                }
                _ => {
                    rects.push(("result_row_5", row.row));
                    rects.push(("result_client_5", row.client));
                    rects.push(("result_outcome_5", row.outcome));
                }
            }
        }
        rects
    }
}

/// Compute logical-pixel control geometry for a client size.
///
/// Sizes below the supported minimum are clamped so the six result rows and
/// all controls remain visible and non-overlapping.
pub fn compute_layout(width: i32, height: i32) -> Layout {
    let width = width.max(MIN_CLIENT_WIDTH);
    let height = height.max(MIN_CLIENT_HEIGHT);
    let margin = 12;
    let gap = 12;

    let banner = rect(margin, 6, width - margin * 2 - 108, 36);
    let retry_button = rect(width - margin - 96, 8, 96, 28);
    let header = rect(margin, 46, width - margin * 2, 18);
    let subtitle = rect(margin, 66, width - margin * 2, 36);
    let main_y = 108;
    let footer_y = height - 10 - 44;
    let main_bottom = footer_y - 6;
    let main_h = (main_bottom - main_y).max(0);

    let inner_w = width - margin * 2;
    let left_w = (((inner_w - gap) * 34) / 100).clamp(320, 420);
    let right_w = (inner_w - gap - left_w).max(0);
    let left_x = margin;
    let right_x = left_x + left_w + gap;

    let add_h = 232;
    let actions_h = 144;
    let add_group = rect(left_x, main_y, left_w, add_h);
    let accounts_group = rect(
        left_x,
        main_y + add_h + 8,
        left_w,
        (main_h - add_h - 16 - actions_h).max(0),
    );
    let actions_group = rect(left_x, main_y + main_h - actions_h, left_w, actions_h);

    let left_inner_x = left_x + 10;
    let left_inner_w = left_w - 20;
    let name_label = rect(left_inner_x, add_group.top + 22, left_inner_w, 16);
    let name_edit = rect(left_inner_x, add_group.top + 38, left_inner_w, 24);
    let token_label = rect(left_inner_x, add_group.top + 68, left_inner_w, 16);
    let token_edit = rect(left_inner_x, add_group.top + 84, left_inner_w, 24);
    let token_note = rect(left_inner_x, add_group.top + 112, left_inner_w, 44);
    let form_message = rect(left_inner_x, add_group.top + 160, left_inner_w, 36);
    let add_button = rect(left_inner_x, add_group.top + 200, 120, 26);

    let active_summary = rect(left_inner_x, accounts_group.top + 20, left_inner_w, 30);
    let account_list = rect(
        left_inner_x,
        accounts_group.top + 54,
        left_inner_w,
        (accounts_group.height() - 54 - 8).max(0),
    );
    let empty_note = account_list;

    let rename_label = rect(left_inner_x, actions_group.top + 20, left_inner_w, 16);
    let rename_edit = rect(left_inner_x, actions_group.top + 36, left_inner_w - 124, 24);
    let rename_button = rect(
        left_inner_x + left_inner_w - 112,
        actions_group.top + 34,
        112,
        28,
    );
    let update_note = rect(left_inner_x, actions_group.top + 64, left_inner_w, 48);
    let update_button = rect(left_inner_x, actions_group.top + 112, 150, 28);

    let results_group = rect(right_x, main_y, right_w, main_h);
    let result_inner_x = right_x + 12;
    let result_inner_w = (right_w - 24).max(0);
    let result_summary = rect(result_inner_x, results_group.top + 18, result_inner_w, 44);
    let result_detail = rect(result_inner_x, results_group.top + 64, result_inner_w, 54);
    let result_header_client = rect(result_inner_x, results_group.top + 122, 108, 16);
    let result_header_outcome = rect(
        result_inner_x + 116,
        results_group.top + 122,
        (result_inner_w - 116).max(0),
        16,
    );
    let rows_top = results_group.top + 140;
    let restart_h = 48;
    let result_restart = rect(
        result_inner_x,
        results_group.top + (results_group.height() - 10 - restart_h).max(0),
        result_inner_w,
        restart_h,
    );
    let rows_bottom = (result_restart.top - 4).max(rows_top);
    let row_h = ((rows_bottom - rows_top) / 6).max(44);
    let result_rows: [RowLayout; 6] = std::array::from_fn(|index| {
        let top = rows_top + index as i32 * row_h;
        let row = rect(result_inner_x, top, result_inner_w, (row_h - 4).max(0));
        let client = rect(row.left + 4, row.top, 104, row.height());
        let outcome = rect(
            row.left + 112,
            row.top,
            (row.width() - 116).max(0),
            row.height(),
        );
        RowLayout {
            row,
            client,
            outcome,
        }
    });

    let feedback = rect(margin, footer_y, (width - margin * 2 - 212).max(0), 44);
    let apply_button = rect(width - margin - 200, footer_y, 200, 36);

    Layout {
        banner,
        retry_button,
        header,
        subtitle,
        add_group,
        name_label,
        name_edit,
        token_label,
        token_edit,
        token_note,
        form_message,
        add_button,
        accounts_group,
        active_summary,
        empty_note,
        account_list,
        actions_group,
        rename_label,
        rename_edit,
        rename_button,
        update_note,
        update_button,
        results_group,
        result_summary,
        result_detail,
        result_header_client,
        result_header_outcome,
        result_rows,
        result_restart,
        feedback,
        apply_button,
    }
}

trait RectExt {
    fn width(&self) -> i32;
    fn height(&self) -> i32;
}

impl RectExt for RECT {
    fn width(&self) -> i32 {
        self.right - self.left
    }

    fn height(&self) -> i32 {
        self.bottom - self.top
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn set_text(hwnd: HWND, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let buffer = wide(text);
    SetWindowTextW(hwnd, buffer.as_ptr());
}

unsafe fn read_text(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    let length = GetWindowTextLengthW(hwnd);
    if length <= 0 {
        return String::new();
    }
    let mut buffer = vec![0u16; length as usize + 1];
    let written = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
    let text = if written > 0 {
        String::from_utf16_lossy(&buffer[..written as usize])
    } else {
        String::new()
    };
    buffer.zeroize();
    text
}

unsafe fn read_secret_text(hwnd: HWND) -> zeroize::Zeroizing<String> {
    if hwnd.is_null() {
        return zeroize::Zeroizing::new(String::new());
    }
    let length = GetWindowTextLengthW(hwnd);
    if length <= 0 {
        return zeroize::Zeroizing::new(String::new());
    }
    let mut buffer = vec![0u16; length as usize + 1];
    let written = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
    let text = if written > 0 {
        String::from_utf16_lossy(&buffer[..written as usize])
    } else {
        String::new()
    };
    buffer.zeroize();
    zeroize::Zeroizing::new(text)
}

struct Controls {
    banner: HWND,
    retry_button: HWND,
    header: HWND,
    subtitle: HWND,
    add_group: HWND,
    name_label: HWND,
    name_edit: HWND,
    token_label: HWND,
    token_edit: HWND,
    token_note: HWND,
    form_message: HWND,
    add_button: HWND,
    accounts_group: HWND,
    active_summary: HWND,
    empty_note: HWND,
    account_list: HWND,
    actions_group: HWND,
    rename_label: HWND,
    rename_edit: HWND,
    rename_button: HWND,
    update_note: HWND,
    update_button: HWND,
    results_group: HWND,
    result_summary: HWND,
    result_detail: HWND,
    result_header_client: HWND,
    result_header_outcome: HWND,
    result_clients: [HWND; 6],
    result_outcomes: [HWND; 6],
    result_restart: HWND,
    feedback: HWND,
    apply_button: HWND,
    scroll_bar: HWND,
}

struct WindowState {
    model: DesktopModel,
    controls: Controls,
    font: HFONT,
    owned_font: bool,
    scale: f32,
    syncing: bool,
    destroyed: bool,
    receiver: Option<Receiver<DispatchOutcome>>,
    active_run_id: Option<u64>,
    timer_active: bool,
    scroll_y: i32,
    confirmation_open: bool,
}

impl Drop for WindowState {
    fn drop(&mut self) {
        self.model.set_token_draft("");
        if self.owned_font && !self.font.is_null() {
            unsafe {
                DeleteObject(self.font as *mut core::ffi::c_void);
            }
        }
    }
}

// The manifest declares system-DPI awareness, matching this single startup DPI sample.
fn window_scale() -> f32 {
    unsafe {
        let hdc = GetDC(std::ptr::null_mut());
        if hdc.is_null() {
            return 1.0;
        }
        let dpi = GetDeviceCaps(hdc, LOGPIXELSX as i32);
        ReleaseDC(std::ptr::null_mut(), hdc);
        if dpi >= 96 {
            dpi as f32 / 96.0
        } else {
            1.0
        }
    }
}

fn create_ui_font() -> (HFONT, bool) {
    unsafe {
        let mut metrics: NONCLIENTMETRICSW = std::mem::zeroed();
        metrics.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
        let ok = windows_sys::Win32::UI::WindowsAndMessaging::SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            metrics.cbSize,
            &mut metrics as *mut _ as *mut core::ffi::c_void,
            0,
        );
        if ok != 0 {
            let font = CreateFontIndirectW(&metrics.lfMessageFont);
            if !font.is_null() {
                return (font, true);
            }
        }
        let stock = GetStockObject(DEFAULT_GUI_FONT) as HFONT;
        (stock, false)
    }
}

unsafe fn create_control(
    parent: HWND,
    instance: HINSTANCE,
    font: HFONT,
    class: &str,
    text: &str,
    style: u32,
    id: i32,
) -> Result<HWND, ()> {
    let class_w = wide(class);
    let text_w = wide(text);
    let hwnd = CreateWindowExW(
        0,
        class_w.as_ptr(),
        text_w.as_ptr(),
        style | WS_CHILD | WS_VISIBLE,
        0,
        0,
        0,
        0,
        parent,
        id as usize as *mut core::ffi::c_void,
        instance,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        return Err(());
    }
    if !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
    Ok(hwnd)
}

fn static_style() -> u32 {
    0x80 // SS_NOPREFIX with default left alignment and word wrap
}

unsafe fn build_controls(hwnd: HWND, instance: HINSTANCE, font: HFONT) -> Result<Controls, ()> {
    let static_base = static_style();
    let button_style = BS_PUSHBUTTON as u32 | WS_TABSTOP;
    let group_style = BS_GROUPBOX as u32;
    let edit_base = WS_BORDER | WS_TABSTOP | 0x80; // ES_AUTOHSCROLL

    let banner = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        STORE_READY_TEXT,
        static_base,
        ID_BANNER,
    )?;
    let retry_button = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Retry",
        button_style,
        ID_RETRY_BUTTON,
    )?;
    let header = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "OpenCode Go Switcher — This Windows PC only",
        static_base,
        0,
    )?;
    let subtitle = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        SUBTITLE_TEXT,
        static_base,
        0,
    )?;
    let add_group = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Add account",
        group_style,
        0,
    )?;
    let name_label = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "Account name",
        static_base,
        0,
    )?;
    let name_edit = create_control(hwnd, instance, font, "EDIT", "", edit_base, ID_NAME_EDIT)?;
    let token_label = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "Token (masked)",
        static_base,
        0,
    )?;
    let token_style = edit_base | 0x20; // ES_PASSWORD
    let token_edit = create_control(hwnd, instance, font, "EDIT", "", token_style, ID_TOKEN_EDIT)?;
    let token_note = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        TOKEN_NOTE_TEXT,
        static_base,
        0,
    )?;
    let form_message = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "",
        static_base,
        ID_FORM_MESSAGE,
    )?;
    let add_button = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Add account",
        button_style,
        ID_ADD_BUTTON,
    )?;
    let accounts_group = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Saved accounts on this PC",
        group_style,
        0,
    )?;
    let active_summary = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "Selected for Apply: none",
        static_base,
        ID_ACTIVE_SUMMARY,
    )?;
    let empty_note = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        EMPTY_ACCOUNTS_TEXT,
        static_base,
        ID_EMPTY_NOTE,
    )?;
    let list_style =
        WS_BORDER | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY as u32 | LBS_NOINTEGRALHEIGHT as u32;
    let account_list = create_control(
        hwnd,
        instance,
        font,
        "LISTBOX",
        "",
        list_style,
        ID_ACCOUNT_LIST,
    )?;
    let actions_group = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Selected account actions",
        group_style,
        0,
    )?;
    let rename_label = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "New name for selected account",
        static_base,
        0,
    )?;
    let rename_edit = create_control(hwnd, instance, font, "EDIT", "", edit_base, ID_RENAME_EDIT)?;
    let rename_button = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Rename selected",
        button_style,
        ID_RENAME_BUTTON,
    )?;
    let update_note = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        UPDATE_NOTE_TEXT,
        static_base,
        0,
    )?;
    let update_button = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Update selected token",
        button_style,
        ID_UPDATE_BUTTON,
    )?;
    let results_group = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Results on this Windows PC",
        group_style,
        0,
    )?;
    let result_summary = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        NO_RESULTS_SUMMARY,
        static_base,
        ID_RESULT_SUMMARY,
    )?;
    let result_detail = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        NO_RESULTS_DETAIL,
        static_base,
        ID_RESULT_DETAIL,
    )?;
    let result_header_client =
        create_control(hwnd, instance, font, "STATIC", "Client", static_base, 0)?;
    let result_header_outcome =
        create_control(hwnd, instance, font, "STATIC", "Outcome", static_base, 0)?;
    let mut result_clients = [std::ptr::null_mut(); 6];
    let mut result_outcomes = [std::ptr::null_mut(); 6];
    for index in 0..6 {
        result_clients[index] = create_control(
            hwnd,
            instance,
            font,
            "STATIC",
            CLIENT_NAMES[index],
            static_base,
            0,
        )?;
        result_outcomes[index] = create_control(
            hwnd,
            instance,
            font,
            "STATIC",
            NO_RESULT_ROW,
            static_base,
            0,
        )?;
    }
    let result_restart = create_control(
        hwnd,
        instance,
        font,
        "STATIC",
        "",
        static_base,
        ID_RESULT_RESTART,
    )?;
    let feedback = create_control(hwnd, instance, font, "STATIC", "", static_base, ID_FEEDBACK)?;
    let apply_button = create_control(
        hwnd,
        instance,
        font,
        "BUTTON",
        "Apply selected token",
        button_style,
        ID_APPLY_BUTTON,
    )?;
    let scroll_bar = create_control(
        hwnd,
        instance,
        font,
        "SCROLLBAR",
        "",
        SBS_VERT as u32 | WS_TABSTOP,
        ID_SCROLL_BAR,
    )?;

    SendMessageW(name_edit, EM_SETLIMITTEXT, 1024, 0);
    SendMessageW(token_edit, EM_SETLIMITTEXT, 1024, 0);
    SendMessageW(rename_edit, EM_SETLIMITTEXT, 1024, 0);

    Ok(Controls {
        banner,
        retry_button,
        header,
        subtitle,
        add_group,
        name_label,
        name_edit,
        token_label,
        token_edit,
        token_note,
        form_message,
        add_button,
        accounts_group,
        active_summary,
        empty_note,
        account_list,
        actions_group,
        rename_label,
        rename_edit,
        rename_button,
        update_note,
        update_button,
        results_group,
        result_summary,
        result_detail,
        result_header_client,
        result_header_outcome,
        result_clients,
        result_outcomes,
        result_restart,
        feedback,
        apply_button,
        scroll_bar,
    })
}

fn scaled(value: i32, scale: f32) -> i32 {
    (value as f32 * scale).round() as i32
}

unsafe fn move_control(hwnd: HWND, rect: RECT, scale: f32, offset_y: i32) {
    if hwnd.is_null() {
        return;
    }
    let x = scaled(rect.left, scale);
    let y = scaled(rect.top, scale) - offset_y;
    let width = scaled(rect.right - rect.left, scale);
    let height = scaled(rect.bottom - rect.top, scale);
    MoveWindow(hwnd, x, y, width.max(1), height.max(1), 1);
}

unsafe fn layout_controls(hwnd: HWND, state: &mut WindowState) {
    let mut client = RECT::default();
    if GetClientRect(hwnd, &mut client) == 0 {
        return;
    }
    let visible_h = (client.bottom as f32 / state.scale).round() as i32;
    let max_scroll = (MIN_CLIENT_HEIGHT - visible_h).max(0);
    let needs_scroll = max_scroll > 0;
    ShowWindow(
        state.controls.scroll_bar,
        if needs_scroll { SW_SHOW } else { SW_HIDE },
    );
    if !needs_scroll {
        state.scroll_y = 0;
    }
    let scroll_y = state.scroll_y.clamp(0, max_scroll);
    state.scroll_y = scroll_y;
    let scrollbar_w = if needs_scroll {
        GetSystemMetrics(SM_CXVSCROLL).max(1)
    } else {
        0
    };
    let logical_w = (((client.right - scrollbar_w).max(1)) as f32 / state.scale).round() as i32;
    let layout = compute_layout(logical_w, visible_h);
    let offset_y = scaled(scroll_y, state.scale);
    let controls = &state.controls;
    let pairs = [
        (controls.banner, layout.banner),
        (controls.retry_button, layout.retry_button),
        (controls.header, layout.header),
        (controls.subtitle, layout.subtitle),
        (controls.add_group, layout.add_group),
        (controls.name_label, layout.name_label),
        (controls.name_edit, layout.name_edit),
        (controls.token_label, layout.token_label),
        (controls.token_edit, layout.token_edit),
        (controls.token_note, layout.token_note),
        (controls.form_message, layout.form_message),
        (controls.add_button, layout.add_button),
        (controls.accounts_group, layout.accounts_group),
        (controls.active_summary, layout.active_summary),
        (controls.empty_note, layout.empty_note),
        (controls.account_list, layout.account_list),
        (controls.actions_group, layout.actions_group),
        (controls.rename_label, layout.rename_label),
        (controls.rename_edit, layout.rename_edit),
        (controls.rename_button, layout.rename_button),
        (controls.update_note, layout.update_note),
        (controls.update_button, layout.update_button),
        (controls.results_group, layout.results_group),
        (controls.result_summary, layout.result_summary),
        (controls.result_detail, layout.result_detail),
        (controls.result_header_client, layout.result_header_client),
        (controls.result_header_outcome, layout.result_header_outcome),
        (controls.result_restart, layout.result_restart),
        (controls.feedback, layout.feedback),
        (controls.apply_button, layout.apply_button),
    ];
    for (hwnd_control, rect) in pairs {
        move_control(hwnd_control, rect, state.scale, offset_y);
    }
    for index in 0..6 {
        move_control(
            controls.result_clients[index],
            layout.result_rows[index].client,
            state.scale,
            offset_y,
        );
        move_control(
            controls.result_outcomes[index],
            layout.result_rows[index].outcome,
            state.scale,
            offset_y,
        );
    }
    if needs_scroll {
        let bar_w = GetSystemMetrics(SM_CXVSCROLL).max(1);
        MoveWindow(
            controls.scroll_bar,
            client.right - bar_w,
            0,
            bar_w,
            client.bottom.max(1),
            1,
        );
        let info = SCROLLINFO {
            cbSize: size_of::<SCROLLINFO>() as u32,
            fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
            nMin: 0,
            nMax: MIN_CLIENT_HEIGHT - 1,
            nPage: visible_h.max(1) as u32,
            nPos: scroll_y,
            nTrackPos: 0,
        };
        SetScrollInfo(controls.scroll_bar, SB_CTL, &info, 1);
    }
}

unsafe fn handle_vscroll(hwnd: HWND, state: &mut WindowState, wparam: WPARAM) {
    let code = (wparam & 0xffff) as i32;
    let mut client = RECT::default();
    if GetClientRect(hwnd, &mut client) == 0 {
        return;
    }
    let visible_h = (client.bottom as f32 / state.scale).round() as i32;
    let max_scroll = (MIN_CLIENT_HEIGHT - visible_h).max(0);
    let current = state.scroll_y;
    let next = match code {
        SB_LINEUP => current - 24,
        SB_LINEDOWN => current + 24,
        SB_PAGEUP => current - visible_h.max(1),
        SB_PAGEDOWN => current + visible_h.max(1),
        SB_TOP => 0,
        SB_BOTTOM => max_scroll,
        SB_THUMBTRACK | SB_THUMBPOSITION => (wparam >> 16) as i32,
        _ => current,
    }
    .clamp(0, max_scroll);
    if next != state.scroll_y {
        state.scroll_y = next;
        layout_controls(hwnd, state);
    }
}

unsafe fn rebuild_account_list(state: &mut WindowState) {
    let list = state.controls.account_list;
    let accounts = state.model.accounts();
    state.syncing = true;
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    for account in &accounts {
        let name = wide(&account.name);
        SendMessageW(list, LB_ADDSTRING, 0, name.as_ptr() as LPARAM);
    }
    let selected = state
        .model
        .selected_slot()
        .and_then(|slot| accounts.iter().position(|account| account.slot == slot))
        .map(|index| index as WPARAM)
        .unwrap_or(usize::MAX);
    SendMessageW(list, LB_SETCURSEL, selected, 0);
    state.syncing = false;
}

unsafe fn restore_list_selection(state: &mut WindowState) {
    let list = state.controls.account_list;
    let accounts = state.model.accounts();
    let selected = state
        .model
        .selected_slot()
        .and_then(|slot| accounts.iter().position(|account| account.slot == slot))
        .map(|index| index as WPARAM)
        .unwrap_or(usize::MAX);
    state.syncing = true;
    SendMessageW(list, LB_SETCURSEL, selected, 0);
    state.syncing = false;
}

unsafe fn update_texts(state: &WindowState) {
    let controls = &state.controls;
    let banner = state
        .model
        .store_error_message()
        .unwrap_or(STORE_READY_TEXT);
    set_text(controls.banner, banner);
    ShowWindow(
        controls.retry_button,
        if state.model.store_unavailable() {
            SW_SHOW
        } else {
            SW_HIDE
        },
    );
    let show_empty = state.model.accounts().is_empty() && !state.model.store_unavailable();
    ShowWindow(
        controls.empty_note,
        if show_empty { SW_SHOW } else { SW_HIDE },
    );
    ShowWindow(
        controls.account_list,
        if show_empty { SW_HIDE } else { SW_SHOW },
    );
    let summary = state.model.selected_summary();
    set_text(controls.active_summary, &summary);
    set_text(controls.form_message, state.model.form_message());
    set_text(controls.feedback, state.model.feedback_message());

    if let Some(name) = state.model.running_account_name() {
        set_text(
            controls.result_summary,
            &format!(
                "Updating Windows-applicable local clients with account \"{}\" on this Windows PC…",
                name
            ),
        );
        set_text(
            controls.result_detail,
            "Update in progress on this Windows PC. Controls are locked until it finishes.",
        );
        for outcome in &controls.result_outcomes {
            set_text(*outcome, WAITING_ROW);
        }
        set_text(controls.result_restart, "");
    } else if let Some(view) = state.model.results() {
        set_text(controls.result_summary, &view.summary);
        set_text(controls.result_detail, &view.detail);
        set_text(controls.result_restart, view.restart_guidance.unwrap_or(""));
        let rows: [String; 6] = std::array::from_fn(|index| view.rows[index].display_text());
        for (index, outcome) in controls.result_outcomes.iter().enumerate() {
            set_text(*outcome, &rows[index]);
        }
    } else {
        set_text(controls.result_summary, NO_RESULTS_SUMMARY);
        set_text(controls.result_detail, NO_RESULTS_DETAIL);
        set_text(controls.result_restart, "");
        for outcome in &controls.result_outcomes {
            set_text(*outcome, NO_RESULT_ROW);
        }
    }
}

unsafe fn refresh_controls(state: &WindowState) {
    let controls = &state.controls;
    let ready = !state.model.store_unavailable() && !state.model.is_running();
    let new_name_empty = GetWindowTextLengthW(controls.name_edit) == 0;
    EnableWindow(controls.name_edit, ready as i32);
    EnableWindow(controls.token_edit, ready as i32);
    EnableWindow(controls.account_list, ready as i32);
    EnableWindow(controls.add_button, state.model.add_enabled() as i32);
    EnableWindow(
        controls.update_button,
        (state.model.update_enabled() && new_name_empty) as i32,
    );
    EnableWindow(controls.rename_edit, state.model.rename_enabled() as i32);
    EnableWindow(controls.rename_button, state.model.rename_enabled() as i32);
    EnableWindow(controls.apply_button, state.model.apply_enabled() as i32);
    EnableWindow(controls.retry_button, state.model.retry_enabled() as i32);
}

unsafe fn apply_effects(hwnd: HWND, state: &mut WindowState, effects: Effects) {
    if effects.clear_new_name || effects.clear_token || effects.clear_rename {
        state.syncing = true;
        let empty = [0u16; 1];
        if effects.clear_new_name {
            SetWindowTextW(state.controls.name_edit, empty.as_ptr());
        }
        if effects.clear_token {
            SetWindowTextW(state.controls.token_edit, empty.as_ptr());
            state.model.set_token_draft("");
        }
        if effects.clear_rename {
            SetWindowTextW(state.controls.rename_edit, empty.as_ptr());
        }
        state.syncing = false;
    }
    if effects.accounts_changed {
        rebuild_account_list(state);
    }
    update_texts(state);
    refresh_controls(state);
    layout_controls(hwnd, state);
    let focus_handle = match effects.focus {
        FocusTarget::None => None,
        FocusTarget::NewName => Some(state.controls.name_edit),
        FocusTarget::Token => Some(state.controls.token_edit),
        FocusTarget::RenameName => Some(state.controls.rename_edit),
        FocusTarget::AccountList => Some(state.controls.account_list),
    };
    if let Some(handle) = focus_handle {
        if !handle.is_null() {
            SetFocus(handle);
        }
    }
}

unsafe fn sync_token_from_edit(state: &mut WindowState) {
    let token = read_secret_text(state.controls.token_edit);
    state.model.set_token_draft(token.as_str());
}

unsafe fn poll_dispatch(hwnd: HWND, state: &mut WindowState) {
    let mut received = None;
    let mut disconnected = false;
    if let Some(receiver) = state.receiver.as_ref() {
        match receiver.try_recv() {
            Ok(outcome) => received = Some(outcome),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => disconnected = true,
        }
    }
    if let Some(outcome) = received {
        state.receiver = None;
        if state.timer_active {
            KillTimer(hwnd, TIMER_ID);
            state.timer_active = false;
        }
        state.active_run_id = None;
        let effects = state.model.finish_dispatch(outcome);
        apply_effects(hwnd, state, effects);
    } else if disconnected {
        state.receiver = None;
        if state.timer_active {
            KillTimer(hwnd, TIMER_ID);
            state.timer_active = false;
        }
        if let Some(run_id) = state.active_run_id.take() {
            let effects = state.model.fail_dispatch(run_id);
            apply_effects(hwnd, state, effects);
        }
    }
}

unsafe fn start_dispatch_job(hwnd: HWND, state: &mut WindowState) {
    let Some(job) = state.model.take_dispatch_job() else {
        return;
    };
    let run_id = job.run_id();
    let (sender, receiver) = mpsc::channel::<DispatchOutcome>();
    state.receiver = Some(receiver);
    state.active_run_id = Some(run_id);
    let spawned = std::thread::Builder::new()
        .name("opencode-go-local-update".to_string())
        .spawn(move || {
            let outcome = job.run();
            let _ = sender.send(outcome);
        });
    match spawned {
        Ok(_) => {
            let timer = SetTimer(hwnd, TIMER_ID, 25, None);
            if timer == 0 {
                state.receiver = None;
                if let Some(active) = state.active_run_id.take() {
                    let effects = state.model.fail_dispatch(active);
                    apply_effects(hwnd, state, effects);
                }
            } else {
                state.timer_active = true;
                update_texts(state);
                refresh_controls(state);
            }
        }
        Err(_) => {
            state.receiver = None;
            if let Some(active) = state.active_run_id.take() {
                let effects = state.model.fail_dispatch(active);
                apply_effects(hwnd, state, effects);
            }
        }
    }
}

unsafe fn handle_add(hwnd: HWND, state: &mut WindowState) {
    sync_token_from_edit(state);
    let name = read_text(state.controls.name_edit);
    let effects = state.model.click_add(&name);
    apply_effects(hwnd, state, effects);
}

unsafe fn handle_update(hwnd: HWND, state: &mut WindowState) {
    sync_token_from_edit(state);
    let new_name = read_text(state.controls.name_edit);
    let effects = state.model.click_update(&new_name);
    apply_effects(hwnd, state, effects);
}

unsafe fn handle_rename(hwnd: HWND, state: &mut WindowState) {
    let new_name = read_text(state.controls.rename_edit);
    let effects = state.model.click_rename(&new_name);
    apply_effects(hwnd, state, effects);
}

unsafe fn prepare_apply(hwnd: HWND, state: &mut WindowState) -> Option<String> {
    let effects = state.model.click_apply();
    let open = effects.open_confirmation;
    apply_effects(hwnd, state, effects);
    if !open {
        return None;
    }
    state.model.confirmation_text()
}

unsafe fn finish_apply(hwnd: HWND, state: &mut WindowState, accepted: bool) {
    let effects = state.model.confirm_pending(accepted);
    apply_effects(hwnd, state, effects);
    if accepted {
        start_dispatch_job(hwnd, state);
    }
}

unsafe fn show_confirmation(hwnd: HWND, text: &str) -> bool {
    let text_w = wide(text);
    let title_w = wide(CONFIRM_TITLE);
    let response = MessageBoxW(
        hwnd,
        text_w.as_ptr(),
        title_w.as_ptr(),
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    );
    response == windows_sys::Win32::UI::WindowsAndMessaging::IDYES
}

unsafe fn handle_list_change(hwnd: HWND, state: &mut WindowState) {
    if state.syncing {
        return;
    }
    let list = state.controls.account_list;
    let selection = SendMessageW(list, LB_GETCURSEL, 0, 0);
    if selection < 0 {
        restore_list_selection(state);
        return;
    }
    let accounts = state.model.accounts();
    let Some(account) = accounts.get(selection as usize) else {
        restore_list_selection(state);
        return;
    };
    let slot = account.slot.clone();
    let effects = state.model.select_account(&slot);
    apply_effects(hwnd, state, effects);
    if state.model.selected_slot() != Some(slot.as_str()) {
        restore_list_selection(state);
    }
}

unsafe fn handle_command(hwnd: HWND, state: &mut WindowState, wparam: WPARAM) {
    let id = (wparam & 0xffff) as i32;
    let code = ((wparam >> 16) & 0xffff) as u32;
    match id {
        ID_ADD_BUTTON if code == BN_CLICKED => handle_add(hwnd, state),
        ID_UPDATE_BUTTON if code == BN_CLICKED => handle_update(hwnd, state),
        ID_RENAME_BUTTON if code == BN_CLICKED => handle_rename(hwnd, state),
        ID_RETRY_BUTTON if code == BN_CLICKED => {
            let effects = state.model.reload();
            apply_effects(hwnd, state, effects);
        }
        ID_ACCOUNT_LIST if code == LBN_SELCHANGE => handle_list_change(hwnd, state),
        ID_TOKEN_EDIT if code == EN_CHANGE => {
            if !state.syncing {
                sync_token_from_edit(state);
            }
        }
        ID_NAME_EDIT if code == EN_CHANGE => {
            if !state.syncing {
                refresh_controls(state);
            }
        }
        _ => {}
    }
}

unsafe fn handle_minmax(hwnd: HWND, state: &WindowState, lparam: LPARAM) -> LRESULT {
    let pointer = lparam as *mut MINMAXINFO;
    if pointer.is_null() {
        return 0;
    }
    let info = &mut *pointer;
    let min_w = scaled(MIN_CLIENT_WIDTH, state.scale);
    let min_h = scaled(MIN_CLIENT_HEIGHT, state.scale);
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: min_w,
        bottom: min_h,
    };
    let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
    let exstyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
    if AdjustWindowRectEx(&mut rect, style, 0, exstyle) != 0 {
        info.ptMinTrackSize.x = rect.right - rect.left;
        info.ptMinTrackSize.y = rect.bottom - rect.top;
    } else {
        info.ptMinTrackSize.x = min_w + 16;
        info.ptMinTrackSize.y = min_h + 39;
    }
    0
}

unsafe fn dispatch_message(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_NCDESTROY {
        let pointer = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WindowState>;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if !pointer.is_null() {
            let boxed = Box::from_raw(pointer);
            let unborrowed = match boxed.try_borrow_mut() {
                Ok(guard) => {
                    drop(guard);
                    true
                }
                Err(_) => false,
            };
            if unborrowed {
                drop(boxed);
            } else {
                std::mem::forget(boxed);
            }
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let pointer = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WindowState>;
    if pointer.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let cell = &*pointer;
    if msg == WM_CLOSE || (msg == WM_SYSCOMMAND && (wparam & 0xFFF0) == SC_CLOSE as WPARAM) {
        let guard = match cell.try_borrow_mut() {
            Ok(guard) => guard,
            Err(_) => return 0,
        };
        if guard.model.is_running() {
            set_text(guard.controls.feedback, CLOSE_BLOCKED_TEXT);
            return 0;
        }
        if guard.confirmation_open {
            set_text(guard.controls.feedback, CONFIRM_CLOSE_BLOCKED_TEXT);
            return 0;
        }
        drop(guard);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    if msg == WM_COMMAND {
        let id = (wparam & 0xffff) as i32;
        let code = ((wparam >> 16) & 0xffff) as u32;
        if id == ID_APPLY_BUTTON && code == BN_CLICKED {
            let confirmation = {
                let mut guard = match cell.try_borrow_mut() {
                    Ok(guard) => guard,
                    Err(_) => {
                        PostMessageW(hwnd, msg, wparam, lparam);
                        return 0;
                    }
                };
                if guard.destroyed || guard.confirmation_open || guard.model.is_running() {
                    return 0;
                }
                if !guard.model.apply_enabled() {
                    let effects = guard.model.click_apply();
                    apply_effects(hwnd, &mut *guard, effects);
                    return 0;
                }
                let Some(text) = prepare_apply(hwnd, &mut *guard) else {
                    return 0;
                };
                guard.confirmation_open = true;
                text
            };
            let accepted = show_confirmation(hwnd, &confirmation);
            if IsWindow(hwnd) == 0 {
                return 0;
            }
            let current = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WindowState>;
            if current.is_null() || current != pointer {
                return 0;
            }
            let mut guard = match (&*current).try_borrow_mut() {
                Ok(guard) => guard,
                Err(_) => return 0,
            };
            if guard.destroyed {
                return 0;
            }
            guard.confirmation_open = false;
            finish_apply(hwnd, &mut *guard, accepted);
            return 0;
        }
    }
    if !matches!(
        msg,
        WM_SIZE
            | WM_SETFOCUS
            | WM_GETMINMAXINFO
            | WM_COMMAND
            | WM_TIMER
            | WM_VSCROLL
            | WM_MOUSEWHEEL
            | WM_DESTROY
    ) {
        // DefWindowProcW may synchronously raise WM_SYSCOMMAND SC_CLOSE (for
        // example from a non-client caption-button click). Calling it while
        // WindowState is borrowed makes the close branch's try_borrow_mut
        // fail and silently ignores the close.
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let mut guard = match cell.try_borrow_mut() {
        Ok(guard) => guard,
        Err(_) => {
            if msg == WM_DESTROY {
                PostQuitMessage(0);
                return 0;
            }
            if msg == WM_SIZE || msg == WM_TIMER {
                PostMessageW(hwnd, msg, wparam, lparam);
                return 0;
            }
            if msg == WM_COMMAND {
                let code = ((wparam >> 16) & 0xffff) as u32;
                if code == BN_CLICKED || code == LBN_SELCHANGE {
                    PostMessageW(hwnd, msg, wparam, lparam);
                }
                return 0;
            }
            if msg == WM_SETFOCUS || msg == WM_GETMINMAXINFO {
                return 0;
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
    };
    let state = &mut *guard;
    match msg {
        WM_SIZE => {
            if !state.destroyed {
                layout_controls(hwnd, state);
            }
            0
        }
        WM_SETFOCUS => {
            if !state.destroyed && !state.controls.name_edit.is_null() {
                SetFocus(state.controls.name_edit);
            }
            0
        }
        WM_GETMINMAXINFO => handle_minmax(hwnd, state, lparam),
        WM_COMMAND => {
            handle_command(hwnd, state, wparam);
            0
        }
        WM_TIMER => {
            if state.timer_active && wparam == TIMER_ID {
                poll_dispatch(hwnd, state);
            }
            0
        }
        WM_VSCROLL => {
            if lparam as HWND == state.controls.scroll_bar {
                handle_vscroll(hwnd, state, wparam);
            }
            0
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam >> 16) as u16 as i16) as i32;
            if delta > 0 {
                state.scroll_y -= 72;
            } else if delta < 0 {
                state.scroll_y += 72;
            }
            layout_controls(hwnd, state);
            0
        }
        WM_DESTROY => {
            state.destroyed = true;
            state.receiver = None;
            if state.timer_active {
                KillTimer(hwnd, TIMER_ID);
                state.timer_active = false;
            }
            state.model.set_token_draft("");
            let empty = [0u16; 1];
            if !state.controls.token_edit.is_null() {
                SetWindowTextW(state.controls.token_edit, empty.as_ptr());
            }
            PostQuitMessage(0);
            0
        }
        _ => 0,
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let result = catch_unwind(AssertUnwindSafe(|| {
        dispatch_message(hwnd, msg, wparam, lparam)
    }));
    match result {
        Ok(value) => value,
        Err(_) => {
            if msg == WM_DESTROY {
                PostQuitMessage(1);
            }
            0
        }
    }
}

pub fn run() -> Result<(), String> {
    let store = WindowsCredentialStore::new();
    run_with(Box::new(store), Arc::new(SystemApplyDispatch))
}

pub fn run_with(
    store: Box<dyn DesktopStore>,
    dispatch: Arc<dyn ApplyDispatch>,
) -> Result<(), String> {
    let scale = window_scale();
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class_name = wide(CLASS_NAME);
    let small_icon = unsafe {
        LoadImageW(
            instance,
            1usize as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_DEFAULTCOLOR,
        )
    };
    let big_icon = unsafe {
        LoadImageW(
            instance,
            1usize as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXICON),
            GetSystemMetrics(SM_CYICON),
            LR_DEFAULTCOLOR,
        )
    };
    let class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfnWndProc: Some(window_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: big_icon,
        hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
        hbrBackground: unsafe { GetSysColorBrush(COLOR_BTNFACE) },
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: small_icon,
    };
    unsafe {
        RegisterClassExW(&class);
    }
    let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
    let exstyle = WS_EX_APPWINDOW | WS_EX_CONTROLPARENT;
    let mut window_rect = RECT {
        left: 0,
        top: 0,
        right: scaled(DEFAULT_CLIENT_WIDTH, scale),
        bottom: scaled(DEFAULT_CLIENT_HEIGHT, scale),
    };
    unsafe {
        if AdjustWindowRectEx(&mut window_rect, style, 0, exstyle) == 0 {
            window_rect.right += 16;
            window_rect.bottom += 39;
        }
    }
    let desired_w = window_rect.right - window_rect.left;
    let desired_h = window_rect.bottom - window_rect.top;
    let mut work = RECT::default();
    let has_work = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            &mut work as *mut _ as *mut core::ffi::c_void,
            0,
        ) != 0
            && work.right > work.left
            && work.bottom > work.top
    };
    let (window_x, window_y, window_w, window_h) = if has_work {
        let work_w = work.right - work.left;
        let work_h = work.bottom - work.top;
        let width = desired_w.min(work_w);
        let height = desired_h.min(work_h);
        (
            work.left + (work_w - width) / 2,
            work.top + (work_h - height) / 2,
            width,
            height,
        )
    } else {
        (100, 100, desired_w, desired_h)
    };
    let title = wide(WINDOW_TITLE);
    let hwnd = unsafe {
        CreateWindowExW(
            exstyle,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            window_x,
            window_y,
            window_w,
            window_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err("Could not create the OpenCode Go Switcher window.".to_string());
    }
    unsafe {
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, small_icon as LPARAM);
        SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, big_icon as LPARAM);
    }
    let (font, owned_font) = create_ui_font();
    let controls = match unsafe { build_controls(hwnd, instance, font) } {
        Ok(controls) => controls,
        Err(()) => {
            unsafe {
                DestroyWindow(hwnd);
            }
            return Err("Could not create the application controls.".to_string());
        }
    };
    let model = DesktopModel::with_store_and_dispatch(store, dispatch);
    let state = WindowState {
        model,
        controls,
        font,
        owned_font,
        scale,
        syncing: false,
        destroyed: false,
        receiver: None,
        active_run_id: None,
        timer_active: false,
        scroll_y: 0,
        confirmation_open: false,
    };
    let pointer = Box::into_raw(Box::new(RefCell::new(state)));
    let cell = unsafe { &*pointer };
    let focus_handle = unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, pointer as isize);
        {
            let mut guard = cell.borrow_mut();
            rebuild_account_list(&mut *guard);
            update_texts(&*guard);
            refresh_controls(&*guard);
            layout_controls(hwnd, &mut *guard);
            guard.controls.name_edit
        }
    };
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetFocus(focus_handle);
    }
    let mut message: MSG = unsafe { std::mem::zeroed() };
    let mut error = false;
    loop {
        let received = unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) };
        if received == -1 {
            error = true;
            break;
        }
        if received == 0 {
            break;
        }
        let handled = unsafe { IsDialogMessageW(hwnd, &message) };
        if handled == 0 {
            unsafe {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
    if unsafe { IsWindow(hwnd) } != 0 {
        unsafe {
            DestroyWindow(hwnd);
        }
    }
    if error {
        Err("The window message loop stopped unexpectedly.".to_string())
    } else {
        Ok(())
    }
}
