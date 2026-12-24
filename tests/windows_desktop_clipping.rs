//! Native Windows clipping, reentrancy, close-while-running, and work-area tests.
//!
//! Uses only synthetic stores/dispatches, isolated Wine windows, and actual
//! DrawTextW measurements with each STATIC control's font. No real credential,
//! profile, or network state is touched.

#![cfg(all(windows, feature = "desktop"))]

use opencode_go_switcher::receiver::{
    ClientReport, Clients, Reason, Report, ReportResult, Schema, Status,
};
use opencode_go_switcher::store::{KeyringError, StoredAccount};
use opencode_go_switcher::windows_desktop::model::{ApplyDispatch, DesktopStore, WINDOW_TITLE};
use opencode_go_switcher::windows_desktop::ui::{
    run_with, DEFAULT_CLIENT_HEIGHT, DEFAULT_CLIENT_WIDTH, ID_ACCOUNT_LIST, ID_ACTIVE_SUMMARY,
    ID_APPLY_BUTTON, ID_FEEDBACK, ID_NAME_EDIT, ID_RESULT_DETAIL, ID_RESULT_RESTART,
    ID_RESULT_SUMMARY, ID_TOKEN_EDIT, MIN_CLIENT_HEIGHT, MIN_CLIENT_WIDTH,
};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    DrawTextW, GetDC, GetDeviceCaps, MapWindowPoints, ReleaseDC, SelectObject, DT_CALCRECT,
    DT_NOPREFIX, DT_WORDBREAK, LOGPIXELSX,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    mouse_event, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, FindWindowW, GetClassNameW, GetClientRect, GetDlgItem, GetForegroundWindow,
    GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW, GetWindowTextW, IsWindow,
    IsWindowVisible, PostMessageW, SendMessageW, SetCursorPos, SetForegroundWindow, SetWindowPos,
    SystemParametersInfoW, BM_CLICK, BN_CLICKED, GWL_STYLE, HTCLOSE, IDNO, IDYES, LBN_SELCHANGE,
    LB_GETCOUNT, LB_GETCURSEL, LB_GETTEXT, LB_SETCURSEL, SB_BOTTOM, SB_LINEDOWN, SB_PAGEDOWN,
    SB_THUMBTRACK, SB_TOP, SC_CLOSE, SPI_GETWORKAREA, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOOWNERZORDER, SWP_NOSENDCHANGING, SWP_NOZORDER, WM_CLOSE, WM_COMMAND, WM_GETFONT,
    WM_NCHITTEST, WM_SETTEXT, WM_SYSCOMMAND, WM_VSCROLL, WS_DISABLED,
};
use zeroize::Zeroizing;

const TOKEN_ALPHA: &str = "sk-fake-clipping-token-555";
const TOKEN_BRAVO: &str = "sk-fake-clipping-token-666";
const TOKEN_C: &str = "sk-fake-clipping-token-777";
const CONFIRM_TITLE: &str = "Confirm local update";
const SCROLL_BAR_ID: i32 = 118;
static WINDOW_TEST_LOCK: Mutex<()> = Mutex::new(());

struct EmptyStore;

impl DesktopStore for EmptyStore {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        Ok(Vec::new())
    }
    fn create_account(&mut self, _: &str, _: &str) -> Result<String, KeyringError> {
        Err(KeyringError::Failed)
    }
    fn update_account_token(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), KeyringError> {
        Err(KeyringError::Failed)
    }
    fn rename_account_checked(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), KeyringError> {
        Err(KeyringError::Failed)
    }
}

struct ClipStore {
    accounts: Vec<(&'static str, &'static str, &'static str)>,
}

impl DesktopStore for ClipStore {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        Ok(self
            .accounts
            .iter()
            .map(|(slot, name, token)| StoredAccount {
                slot: slot.to_string(),
                name: name.to_string(),
                raw_label: name.to_string(),
                token: Zeroizing::new(token.to_string()),
            })
            .collect())
    }
    fn create_account(&mut self, _: &str, _: &str) -> Result<String, KeyringError> {
        Err(KeyringError::Failed)
    }
    fn update_account_token(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), KeyringError> {
        Err(KeyringError::Failed)
    }
    fn rename_account_checked(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), KeyringError> {
        Err(KeyringError::Failed)
    }
}

#[derive(Clone)]
struct SharedStore {
    accounts: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl SharedStore {
    fn new(accounts: &[(&str, &str, &str)]) -> Self {
        Self {
            accounts: Arc::new(Mutex::new(
                accounts
                    .iter()
                    .map(|(slot, name, token)| {
                        (slot.to_string(), name.to_string(), token.to_string())
                    })
                    .collect(),
            )),
        }
    }

    fn add(&self, slot: &str, name: &str, token: &str) {
        self.accounts
            .lock()
            .unwrap()
            .push((slot.to_string(), name.to_string(), token.to_string()));
    }
}

impl DesktopStore for SharedStore {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        Ok(self
            .accounts
            .lock()
            .unwrap()
            .iter()
            .map(|(slot, name, token)| StoredAccount {
                slot: slot.clone(),
                name: name.clone(),
                raw_label: name.clone(),
                token: Zeroizing::new(token.clone()),
            })
            .collect())
    }
    fn create_account(&mut self, _: &str, _: &str) -> Result<String, KeyringError> {
        Err(KeyringError::Failed)
    }
    fn update_account_token(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), KeyringError> {
        Err(KeyringError::Failed)
    }
    fn rename_account_checked(
        &mut self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> Result<(), KeyringError> {
        Err(KeyringError::Failed)
    }
}

fn client(status: Status, reason: Reason) -> ClientReport {
    ClientReport { status, reason }
}

fn full_updated_report() -> Report {
    let updated = client(Status::Updated, Reason::Updated);
    Report {
        schema: Schema::V3,
        ok: true,
        result: ReportResult::Updated,
        exit_code: ReportResult::Updated.exit_code(),
        clients: Clients {
            pi: updated.clone(),
            gentle_shell: updated.clone(),
            hermes: updated.clone(),
            token_bar: updated.clone(),
            opencode: updated.clone(),
            rune: updated,
        },
    }
}

fn partial_report() -> Report {
    Report {
        schema: Schema::V3,
        ok: false,
        result: ReportResult::Partial,
        exit_code: ReportResult::Partial.exit_code(),
        clients: Clients {
            pi: client(Status::Updated, Reason::Updated),
            gentle_shell: client(Status::Updated, Reason::SharedWithPi),
            hermes: client(Status::Failed, Reason::CorruptEnv),
            token_bar: client(Status::Failed, Reason::AmbiguousCredential),
            opencode: client(Status::Failed, Reason::CorruptJson),
            rune: client(Status::Skipped, Reason::ProfileMissing),
        },
    }
}

struct NeverDispatch;

impl ApplyDispatch for NeverDispatch {
    fn apply(&self, _: &str) -> Result<Report, ()> {
        Err(())
    }
}

struct ReportDispatch {
    report: Report,
    calls: Arc<Mutex<Vec<String>>>,
}

impl ApplyDispatch for ReportDispatch {
    fn apply(&self, token: &str) -> Result<Report, ()> {
        self.calls.lock().unwrap().push(token.to_string());
        Ok(self.report.clone())
    }
}

struct BlockingDispatch {
    started: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl ApplyDispatch for BlockingDispatch {
    fn apply(&self, token: &str) -> Result<Report, ()> {
        self.calls.lock().unwrap().push(token.to_string());
        if let Some(sender) = self.started.lock().unwrap().take() {
            let _ = sender.send(());
        }
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10));
        Ok(full_updated_report())
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn window_scale_for_test(hwnd: HWND) -> f32 {
    unsafe {
        let dc = GetDC(hwnd);
        if dc.is_null() {
            return 1.0;
        }
        let dpi = GetDeviceCaps(dc, LOGPIXELSX as i32);
        ReleaseDC(hwnd, dc);
        if dpi >= 96 {
            dpi as f32 / 96.0
        } else {
            1.0
        }
    }
}

unsafe fn window_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buffer = vec![0u16; len as usize + 1];
    let got = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
    String::from_utf16_lossy(&buffer[..got.max(0) as usize])
}

fn text_of(hwnd: HWND, id: i32) -> String {
    unsafe {
        let control = GetDlgItem(hwnd, id);
        if control.is_null() {
            String::new()
        } else {
            window_text(control)
        }
    }
}

fn command_wparam(id: i32, code: u32) -> WPARAM {
    ((code as usize) << 16) | (id as u16 as usize)
}

fn control_enabled(hwnd: HWND) -> bool {
    unsafe { (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_DISABLED as isize) == 0 }
}

struct Session {
    hwnd: HWND,
    join: Option<JoinHandle<Result<(), String>>>,
}

impl Session {
    fn launch(store: Box<dyn DesktopStore>, dispatch: Arc<dyn ApplyDispatch>) -> Self {
        let join = thread::Builder::new()
            .name("clipping-window".to_string())
            .spawn(move || run_with(store, dispatch))
            .expect("spawn window thread");
        let title = wide(WINDOW_TITLE);
        let deadline = Instant::now() + Duration::from_secs(8);
        let hwnd = loop {
            let found = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
            if !found.is_null() && unsafe { IsWindowVisible(found) } != 0 {
                break found;
            }
            assert!(
                !join.is_finished(),
                "window thread exited before showing: {:?}",
                join.is_finished()
            );
            assert!(Instant::now() < deadline, "main window not shown");
            thread::sleep(Duration::from_millis(10));
        };
        Self {
            hwnd,
            join: Some(join),
        }
    }

    fn close(mut self) -> Result<(), String> {
        unsafe {
            PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
        }
        let join = self.join.take().expect("window join handle");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !join.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(join.is_finished(), "window did not close after WM_CLOSE");
        join.join().expect("window thread panicked")
    }

    fn wait_for_exit(mut self) -> Result<(), String> {
        let join = self.join.take().expect("window join handle");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !join.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            join.is_finished(),
            "window did not exit after close request"
        );
        join.join().expect("window thread panicked")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let Some(join) = self.join.take() else {
            return;
        };
        unsafe {
            if !self.hwnd.is_null() && IsWindow(self.hwnd) != 0 {
                PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while !join.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if join.is_finished() {
            let _ = join.join();
        } else {
            std::mem::forget(join);
        }
    }
}

struct Clipped {
    text: String,
    id: i32,
    width: i32,
    height: i32,
    needed: i32,
}

unsafe extern "system" fn inspect_static(hwnd: HWND, lparam: LPARAM) -> i32 {
    let clipped = &mut *(lparam as *mut Vec<Clipped>);
    let mut class = [0u16; 64];
    let count = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
    let class = String::from_utf16_lossy(&class[..count.max(0) as usize]);
    if !class.eq_ignore_ascii_case("Static") {
        return 1;
    }
    let text = window_text(hwnd);
    if text.is_empty() {
        return 1;
    }
    let mut rect = RECT::default();
    if GetClientRect(hwnd, &mut rect) == 0 {
        return 1;
    }
    let width = rect.right - rect.left;
    let height = rect.bottom - rect.top;
    if width <= 0 || height <= 0 {
        return 1;
    }
    let font = SendMessageW(hwnd, WM_GETFONT, 0, 0) as *mut core::ffi::c_void;
    let dc = GetDC(hwnd);
    if dc.is_null() {
        return 1;
    }
    let old = if font.is_null() {
        std::ptr::null_mut()
    } else {
        SelectObject(dc, font)
    };
    let mut measured = RECT {
        left: 0,
        top: 0,
        right: width,
        bottom: 0,
    };
    let text_w = wide(&text);
    DrawTextW(
        dc,
        text_w.as_ptr(),
        -1,
        &mut measured,
        DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
    );
    if !old.is_null() {
        SelectObject(dc, old);
    }
    ReleaseDC(hwnd, dc);
    let needed = measured.bottom - measured.top;
    if needed > height {
        clipped.push(Clipped {
            text,
            id: windows_sys::Win32::UI::WindowsAndMessaging::GetDlgCtrlID(hwnd),
            width,
            height,
            needed,
        });
    }
    1
}

fn clipped_static_texts(hwnd: HWND) -> Vec<Clipped> {
    let mut clipped: Vec<Clipped> = Vec::new();
    unsafe {
        EnumChildWindows(
            hwnd,
            Some(inspect_static),
            &mut clipped as *mut Vec<Clipped> as LPARAM,
        );
    }
    clipped
}

fn assert_no_clipped(hwnd: HWND, context: &str) {
    let clipped = clipped_static_texts(hwnd);
    assert!(
        clipped.is_empty(),
        "{context} clipped static text: {}",
        clipped
            .iter()
            .map(|item| format!(
                "id={} {:?} width={} height={} needs={}",
                item.id, item.text, item.width, item.height, item.needed
            ))
            .collect::<Vec<_>>()
            .join(" | ")
    );
}

unsafe extern "system" fn collect_static_text(hwnd: HWND, lparam: LPARAM) -> i32 {
    let texts = &mut *(lparam as *mut Vec<String>);
    let mut class = [0u16; 64];
    let count = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
    let class = String::from_utf16_lossy(&class[..count.max(0) as usize]);
    if class.eq_ignore_ascii_case("Static") {
        let text = window_text(hwnd);
        if !text.is_empty() {
            texts.push(text);
        }
    }
    1
}

fn static_texts(hwnd: HWND) -> Vec<String> {
    let mut texts = Vec::new();
    unsafe {
        EnumChildWindows(
            hwnd,
            Some(collect_static_text),
            &mut texts as *mut Vec<String> as LPARAM,
        );
    }
    texts
}

fn resize_to_client(hwnd: HWND, logical_width: i32, logical_height: i32) {
    resize_to_client_inner(hwnd, logical_width, logical_height, false);
}

fn resize_to_client_fitting_work_area(hwnd: HWND, logical_width: i32, logical_height: i32) {
    resize_to_client_inner(hwnd, logical_width, logical_height, true);
}

fn resize_to_client_inner(
    hwnd: HWND,
    logical_width: i32,
    logical_height: i32,
    fit_work_area: bool,
) {
    let scale = window_scale_for_test(hwnd);
    let mut target_w = (logical_width as f32 * scale).round() as i32;
    let mut target_h = (logical_height as f32 * scale).round() as i32;
    unsafe {
        let mut outer = RECT::default();
        let mut client = RECT::default();
        assert_ne!(GetWindowRect(hwnd, &mut outer), 0);
        assert_ne!(GetClientRect(hwnd, &mut client), 0);
        let frame_w = (outer.right - outer.left) - (client.right - client.left);
        let frame_h = (outer.bottom - outer.top) - (client.bottom - client.top);
        if fit_work_area {
            let mut work = RECT::default();
            let has_work = SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                &mut work as *mut _ as *mut core::ffi::c_void,
                0,
            ) != 0
                && work.right > work.left
                && work.bottom > work.top;
            if has_work {
                let max_w = (work.right - work.left - frame_w).max(0);
                let max_h = (work.bottom - work.top - frame_h).max(0);
                target_w = target_w.min(max_w);
                target_h = target_h.min(max_h);
            }
        }
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            target_w + frame_w,
            target_h + frame_h,
            SWP_NOMOVE
                | SWP_NOZORDER
                | SWP_NOACTIVATE
                | SWP_NOOWNERZORDER
                | SWP_NOSENDCHANGING,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let mut current = RECT::default();
        unsafe {
            GetClientRect(hwnd, &mut current);
        }
        let width = current.right - current.left;
        let height = current.bottom - current.top;
        if (width - target_w).abs() <= 4 && (height - target_h).abs() <= 4 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "window did not resize to client {target_w}x{target_h}, got {width}x{height}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_until<F: FnMut() -> bool>(mut predicate: F, description: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_confirm_dialog() -> HWND {
    let title = wide(CONFIRM_TITLE);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let dialog = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !dialog.is_null() && unsafe { IsWindowVisible(dialog) } != 0 {
            return dialog;
        }
        assert!(
            Instant::now() < deadline,
            "confirmation dialog did not open"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn respond_to_confirmation(dialog: HWND, accept: bool) {
    let id = if accept { IDYES } else { IDNO };
    unsafe {
        let button = GetDlgItem(dialog, id);
        if !button.is_null() {
            PostMessageW(button, BM_CLICK, 0, 0);
        } else {
            PostMessageW(dialog, WM_COMMAND, id as WPARAM, 0);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while unsafe { IsWindowVisible(dialog) } != 0 {
        assert!(
            Instant::now() < deadline,
            "confirmation dialog did not close"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn post_apply(hwnd: HWND) {
    unsafe {
        PostMessageW(
            hwnd,
            WM_COMMAND,
            command_wparam(ID_APPLY_BUTTON, BN_CLICKED),
            0,
        );
    }
}

fn hit_test_lparam(x: i32, y: i32) -> LPARAM {
    (((y as u16 as usize) << 16) | (x as u16 as usize)) as LPARAM
}

fn send_nonclient_close_click(hwnd: HWND) {
    unsafe {
        let mut outer = RECT::default();
        assert_ne!(GetWindowRect(hwnd, &mut outer), 0);
        let max_offset_x = 200.min((outer.right - outer.left).max(1));
        let max_offset_y = 120.min((outer.bottom - outer.top).max(1));
        let mut close_point = None;
        'scan: for y in (outer.top..outer.top + max_offset_y).step_by(4) {
            for x in (outer.right - max_offset_x..outer.right).step_by(4) {
                let lparam = hit_test_lparam(x, y);
                if SendMessageW(hwnd, WM_NCHITTEST, 0, lparam) == HTCLOSE as isize {
                    close_point = Some((x, y));
                    break 'scan;
                }
            }
        }
        let (x, y) = close_point.expect("title bar point that hit-tests as HTCLOSE");
        SetForegroundWindow(hwnd);
        wait_until(
            || GetForegroundWindow() == hwnd,
            "window foreground for close click",
            Duration::from_secs(2),
        );
        assert_ne!(SetCursorPos(x, y), 0, "cursor on close button");
        thread::sleep(Duration::from_millis(50));
        mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
        mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    }
}

fn select_account(hwnd: HWND, index: usize) {
    unsafe {
        let list = GetDlgItem(hwnd, ID_ACCOUNT_LIST);
        assert!(!list.is_null(), "account list missing");
        SendMessageW(list, LB_SETCURSEL, index as WPARAM, 0);
        SendMessageW(
            hwnd,
            WM_COMMAND,
            command_wparam(ID_ACCOUNT_LIST, LBN_SELCHANGE),
            list as LPARAM,
        );
    }
}

fn list_rows(hwnd: HWND) -> (Vec<String>, isize) {
    unsafe {
        let list = GetDlgItem(hwnd, ID_ACCOUNT_LIST);
        assert!(!list.is_null(), "account list missing");
        let count = SendMessageW(list, LB_GETCOUNT, 0, 0);
        let selected = SendMessageW(list, LB_GETCURSEL, 0, 0);
        let mut rows = Vec::new();
        for index in 0..count {
            let mut buffer = [0u16; 256];
            let len = SendMessageW(
                list,
                LB_GETTEXT,
                index as WPARAM,
                buffer.as_mut_ptr() as LPARAM,
            );
            rows.push(String::from_utf16_lossy(&buffer[..len.max(0) as usize]));
        }
        (rows, selected)
    }
}

fn set_edit_text(hwnd: HWND, id: i32, text: &str) {
    unsafe {
        let edit = GetDlgItem(hwnd, id);
        assert!(!edit.is_null(), "edit control missing");
        let text_w = wide(text);
        SendMessageW(edit, WM_SETTEXT, 0, text_w.as_ptr() as LPARAM);
    }
}

fn client_rect_of(parent: HWND, child: HWND) -> RECT {
    let mut rect = RECT::default();
    unsafe {
        assert_ne!(GetWindowRect(child, &mut rect), 0);
        let mut points = [
            POINT {
                x: rect.left,
                y: rect.top,
            },
            POINT {
                x: rect.right,
                y: rect.bottom,
            },
        ];
        MapWindowPoints(std::ptr::null_mut(), parent, points.as_mut_ptr(), 2);
        rect.left = points[0].x;
        rect.top = points[0].y;
        rect.right = points[1].x;
        rect.bottom = points[1].y;
    }
    rect
}

fn assert_visible_in_client(parent: HWND, child_id: i32, context: &str) {
    unsafe {
        let child = GetDlgItem(parent, child_id);
        assert!(!child.is_null(), "{context}: missing control {child_id}");
        let mut client = RECT::default();
        assert_ne!(GetClientRect(parent, &mut client), 0);
        let rect = client_rect_of(parent, child);
        assert!(
            rect.left >= client.left
                && rect.right <= client.right
                && rect.top >= client.top
                && rect.bottom <= client.bottom
                && rect.right > rect.left
                && rect.bottom > rect.top,
            "{context}: control {child_id} rect {},{}-{},{} not inside client {},{}-{},{}",
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
            client.left,
            client.top,
            client.right,
            client.bottom
        );
    }
}

#[test]
fn manifest_declares_system_dpi_awareness_matching_startup_scale() {
    let manifest = include_str!("../opencode-go-switcher.manifest");
    assert!(manifest.contains(">true</dpiAware>"));
    assert!(!manifest.contains("permonitor"));
}

#[test]
fn native_static_text_not_clipped_at_default_and_minimum_sizes() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let session = Session::launch(Box::new(EmptyStore), Arc::new(NeverDispatch));
    let hwnd = session.hwnd;
    assert_no_clipped(hwnd, "default empty store");
    resize_to_client(hwnd, MIN_CLIENT_WIDTH, MIN_CLIENT_HEIGHT);
    assert_no_clipped(hwnd, "minimum empty store");
    resize_to_client_fitting_work_area(hwnd, DEFAULT_CLIENT_WIDTH, DEFAULT_CLIENT_HEIGHT);
    assert_no_clipped(hwnd, "resized default empty store");
    assert_eq!(session.close(), Ok(()));
}

#[test]
fn native_feedback_reports_and_reentrant_edits_fit_at_minimum_and_default() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let store = ClipStore {
        accounts: vec![
            ("slot-a", "Alpha", TOKEN_ALPHA),
            ("slot-b", "Bravo", TOKEN_BRAVO),
        ],
    };
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatch = Arc::new(ReportDispatch {
        report: partial_report(),
        calls: Arc::clone(&calls),
    });
    let session = Session::launch(Box::new(store), dispatch);
    let hwnd = session.hwnd;
    resize_to_client(hwnd, MIN_CLIENT_WIDTH, MIN_CLIENT_HEIGHT);

    post_apply(hwnd);
    wait_until(
        || text_of(hwnd, ID_FEEDBACK).contains("No saved account"),
        "no-selection feedback",
        Duration::from_secs(3),
    );
    assert_no_clipped(hwnd, "minimum with no-selection feedback");
    assert!(calls.lock().unwrap().is_empty());

    select_account(hwnd, 0);
    wait_until(
        || text_of(hwnd, ID_ACTIVE_SUMMARY).contains("Alpha"),
        "Alpha selection",
        Duration::from_secs(3),
    );
    set_edit_text(hwnd, ID_NAME_EDIT, "Draft name");
    set_edit_text(hwnd, ID_TOKEN_EDIT, TOKEN_ALPHA);
    select_account(hwnd, 1);
    wait_until(
        || text_of(hwnd, ID_ACTIVE_SUMMARY).contains("Bravo"),
        "Bravo selection",
        Duration::from_secs(3),
    );
    let token_edit = unsafe { GetDlgItem(hwnd, ID_TOKEN_EDIT) };
    assert_eq!(
        unsafe { GetWindowTextLengthW(token_edit) },
        0,
        "selection change clears token edit"
    );
    select_account(hwnd, 0);
    wait_until(
        || text_of(hwnd, ID_ACTIVE_SUMMARY).contains("Alpha"),
        "Alpha reselection",
        Duration::from_secs(3),
    );
    let apply_button = unsafe { GetDlgItem(hwnd, ID_APPLY_BUTTON) };
    wait_until(
        || control_enabled(apply_button),
        "apply enabled after selection",
        Duration::from_secs(3),
    );

    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    respond_to_confirmation(dialog, false);
    wait_until(
        || text_of(hwnd, ID_FEEDBACK).contains("cancelled"),
        "cancelled feedback",
        Duration::from_secs(3),
    );
    assert!(calls.lock().unwrap().is_empty(), "cancel must not dispatch");
    assert_no_clipped(hwnd, "minimum after cancelled confirmation");

    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    respond_to_confirmation(dialog, true);
    wait_until(
        || text_of(hwnd, ID_RESULT_SUMMARY).contains("Partial"),
        "partial report summary",
        Duration::from_secs(5),
    );
    assert_eq!(calls.lock().unwrap().as_slice(), &[TOKEN_ALPHA.to_string()]);
    assert!(text_of(hwnd, ID_RESULT_DETAIL).contains("not full success"));
    assert!(text_of(hwnd, ID_RESULT_DETAIL).contains("Open Rune"));
    assert!(text_of(hwnd, ID_RESULT_RESTART).contains("Restart"));
    assert_no_clipped(hwnd, "minimum with partial report, Rune guidance, restart");
    let texts = static_texts(hwnd).join("\n");
    assert!(!texts.contains(TOKEN_ALPHA));
    assert!(!texts.contains(TOKEN_BRAVO));

    resize_to_client_fitting_work_area(hwnd, DEFAULT_CLIENT_WIDTH, DEFAULT_CLIENT_HEIGHT);
    assert_no_clipped(hwnd, "default with partial report, Rune guidance, restart");
    assert_eq!(session.close(), Ok(()));
}

#[test]
fn native_close_is_blocked_while_apply_runs_and_succeeds_after_completion() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let store = ClipStore {
        accounts: vec![("slot-a", "Alpha", TOKEN_ALPHA)],
    };
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatch = Arc::new(BlockingDispatch {
        started: Mutex::new(Some(started_tx)),
        release: Mutex::new(release_rx),
        calls: Arc::clone(&calls),
    });
    let session = Session::launch(Box::new(store), dispatch);
    let hwnd = session.hwnd;

    select_account(hwnd, 0);
    let apply_button = unsafe { GetDlgItem(hwnd, ID_APPLY_BUTTON) };
    wait_until(
        || control_enabled(apply_button),
        "apply enabled",
        Duration::from_secs(3),
    );
    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    respond_to_confirmation(dialog, true);
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("dispatch worker started");

    unsafe {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        PostMessageW(hwnd, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0);
    }
    wait_until(
        || text_of(hwnd, ID_FEEDBACK).contains("wait for the result"),
        "close-blocked feedback",
        Duration::from_secs(3),
    );
    assert_ne!(
        unsafe { IsWindow(hwnd) },
        0,
        "window must remain open while running"
    );
    assert_ne!(unsafe { IsWindowVisible(hwnd) }, 0);
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "duplicate dispatch must be blocked"
    );

    post_apply(hwnd);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "apply while running must not dispatch twice"
    );
    assert_ne!(unsafe { IsWindow(hwnd) }, 0);

    release_tx.send(()).expect("release worker");
    wait_until(
        || text_of(hwnd, ID_RESULT_SUMMARY).contains("Complete"),
        "completed result",
        Duration::from_secs(5),
    );
    let texts = static_texts(hwnd).join("\n");
    assert!(!texts.contains(TOKEN_ALPHA), "token leaked in static text");
    unsafe {
        PostMessageW(hwnd, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0);
    }
    assert_eq!(session.wait_for_exit(), Ok(()));
    assert_eq!(calls.lock().unwrap().as_slice(), &[TOKEN_ALPHA.to_string()]);
}

#[test]
fn native_initial_window_fits_primary_work_area_and_minimum_size() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let session = Session::launch(Box::new(EmptyStore), Arc::new(NeverDispatch));
    let hwnd = session.hwnd;
    unsafe {
        let mut work = RECT::default();
        let has_work = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            &mut work as *mut _ as *mut core::ffi::c_void,
            0,
        ) != 0
            && work.right > work.left
            && work.bottom > work.top;
        if has_work {
            let mut window = RECT::default();
            assert_ne!(GetWindowRect(hwnd, &mut window), 0);
            assert!(
                window.left >= work.left
                    && window.top >= work.top
                    && window.right <= work.right
                    && window.bottom <= work.bottom,
                "window {},{}-{},{} must fit work area {},{}-{},{}",
                window.left,
                window.top,
                window.right,
                window.bottom,
                work.left,
                work.top,
                work.right,
                work.bottom
            );
        }
        let mut client = RECT::default();
        assert_ne!(GetClientRect(hwnd, &mut client), 0);
        let scale = window_scale_for_test(hwnd);
        let min_w = (MIN_CLIENT_WIDTH as f32 * scale).round() as i32;
        let min_h = (MIN_CLIENT_HEIGHT as f32 * scale).round() as i32;
        assert!(
            client.right - client.left >= min_w && client.bottom - client.top >= min_h,
            "client {}x{} must fit minimum {}x{}",
            client.right - client.left,
            client.bottom - client.top,
            min_w,
            min_h
        );
    }
    assert_eq!(session.close(), Ok(()));
}

#[test]
fn native_short_client_scroll_keeps_footer_and_results_reachable_then_clamps() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let session = Session::launch(Box::new(EmptyStore), Arc::new(NeverDispatch));
    let hwnd = session.hwnd;
    resize_to_client(hwnd, 1080, 551);
    let scroll_bar = unsafe { GetDlgItem(hwnd, SCROLL_BAR_ID) };
    assert!(
        !scroll_bar.is_null(),
        "vertical scrollbar control must exist"
    );
    wait_until(
        || unsafe { IsWindowVisible(scroll_bar) } != 0,
        "vertical scrollbar visible after short resize",
        Duration::from_secs(3),
    );
    let apply_button = unsafe { GetDlgItem(hwnd, ID_APPLY_BUTTON) };
    let before = client_rect_of(hwnd, apply_button);
    assert!(
        before.bottom > 551,
        "apply button starts below short client"
    );
    unsafe {
        SendMessageW(hwnd, WM_VSCROLL, SB_BOTTOM as WPARAM, scroll_bar as LPARAM);
    }
    assert_visible_in_client(hwnd, ID_APPLY_BUTTON, "scrolled apply button");
    assert_visible_in_client(hwnd, ID_FEEDBACK, "scrolled feedback");
    assert_visible_in_client(hwnd, ID_RESULT_RESTART, "scrolled lower results");
    unsafe {
        SendMessageW(hwnd, WM_VSCROLL, SB_TOP as WPARAM, scroll_bar as LPARAM);
    }
    let top_apply = client_rect_of(hwnd, apply_button);
    assert!(
        top_apply.bottom > 551,
        "top scroll restores below-client footer"
    );
    unsafe {
        SendMessageW(
            hwnd,
            WM_VSCROLL,
            SB_PAGEDOWN as WPARAM,
            scroll_bar as LPARAM,
        );
        SendMessageW(
            hwnd,
            WM_VSCROLL,
            ((40usize) << 16) | SB_THUMBTRACK as usize,
            scroll_bar as LPARAM,
        );
    }
    let thumb_apply = client_rect_of(hwnd, apply_button);
    assert!(
        thumb_apply.bottom < top_apply.bottom,
        "page/thumb commands move content"
    );
    unsafe {
        SendMessageW(
            hwnd,
            WM_VSCROLL,
            SB_LINEDOWN as WPARAM,
            scroll_bar as LPARAM,
        );
        SendMessageW(hwnd, WM_VSCROLL, SB_BOTTOM as WPARAM, scroll_bar as LPARAM);
    }
    assert_visible_in_client(hwnd, ID_APPLY_BUTTON, "bottom after line/page");
    resize_to_client(hwnd, 1080, 700);
    wait_until(
        || unsafe { IsWindowVisible(scroll_bar) } == 0,
        "scrollbar hidden when client is tall enough",
        Duration::from_secs(3),
    );
    assert_visible_in_client(hwnd, ID_APPLY_BUTTON, "resized apply reset");
    assert_eq!(session.close(), Ok(()));
}

#[test]
fn native_syscommand_sc_close_closes_idle_window_normally() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let session = Session::launch(Box::new(EmptyStore), Arc::new(NeverDispatch));
    let hwnd = session.hwnd;
    unsafe {
        PostMessageW(hwnd, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0);
    }
    assert_eq!(session.wait_for_exit(), Ok(()));
}

#[test]
fn native_nonclient_htclose_button_up_closes_idle_and_after_apply_window() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let idle = Session::launch(Box::new(EmptyStore), Arc::new(NeverDispatch));
    send_nonclient_close_click(idle.hwnd);
    assert_eq!(idle.wait_for_exit(), Ok(()));

    let store = ClipStore {
        accounts: vec![("slot-a", "Alpha", TOKEN_ALPHA)],
    };
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatch = Arc::new(ReportDispatch {
        report: partial_report(),
        calls: Arc::clone(&calls),
    });
    let session = Session::launch(Box::new(store), dispatch);
    let hwnd = session.hwnd;
    select_account(hwnd, 0);
    let apply_button = unsafe { GetDlgItem(hwnd, ID_APPLY_BUTTON) };
    wait_until(
        || control_enabled(apply_button),
        "apply enabled",
        Duration::from_secs(3),
    );
    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    respond_to_confirmation(dialog, true);
    wait_until(
        || text_of(hwnd, ID_RESULT_SUMMARY).contains("Partial"),
        "partial result before close",
        Duration::from_secs(5),
    );
    assert_eq!(calls.lock().unwrap().as_slice(), &[TOKEN_ALPHA.to_string()]);
    send_nonclient_close_click(hwnd);
    assert_eq!(session.wait_for_exit(), Ok(()));
}

#[test]
fn native_close_during_confirmation_is_blocked_and_safe() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let store = ClipStore {
        accounts: vec![("slot-a", "Alpha", TOKEN_ALPHA)],
    };
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatch = Arc::new(ReportDispatch {
        report: partial_report(),
        calls: Arc::clone(&calls),
    });
    let session = Session::launch(Box::new(store), dispatch);
    let hwnd = session.hwnd;
    select_account(hwnd, 0);
    let apply_button = unsafe { GetDlgItem(hwnd, ID_APPLY_BUTTON) };
    wait_until(
        || control_enabled(apply_button),
        "apply enabled",
        Duration::from_secs(3),
    );
    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    post_apply(hwnd);
    thread::sleep(Duration::from_millis(120));
    assert_ne!(
        unsafe { IsWindowVisible(dialog) },
        0,
        "queued Apply must not disturb the open confirmation"
    );
    assert!(calls.lock().unwrap().is_empty());
    unsafe {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        PostMessageW(hwnd, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0);
    }
    thread::sleep(Duration::from_millis(120));
    assert_ne!(
        unsafe { IsWindow(hwnd) },
        0,
        "window must survive confirmation close"
    );
    assert_ne!(unsafe { IsWindowVisible(hwnd) }, 0);
    assert_ne!(
        unsafe { IsWindowVisible(dialog) },
        0,
        "confirmation dialog must remain open while close is blocked"
    );
    assert!(
        text_of(hwnd, ID_FEEDBACK).contains("dialog"),
        "blocked confirmation close should explain the dialog"
    );
    respond_to_confirmation(dialog, false);
    wait_until(
        || text_of(hwnd, ID_FEEDBACK).contains("cancelled"),
        "cancelled after blocked close",
        Duration::from_secs(3),
    );
    assert!(calls.lock().unwrap().is_empty());
    unsafe {
        PostMessageW(hwnd, WM_SYSCOMMAND, SC_CLOSE as WPARAM, 0);
    }
    assert_eq!(session.wait_for_exit(), Ok(()));
}

#[test]
fn native_listbox_rebuilds_when_other_accounts_change_during_apply_paths() {
    let _lock = WINDOW_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let store = SharedStore::new(&[
        ("slot-a", "Alpha", TOKEN_ALPHA),
        ("slot-b", "Bravo", TOKEN_BRAVO),
    ]);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatch = Arc::new(ReportDispatch {
        report: partial_report(),
        calls: Arc::clone(&calls),
    });
    let session = Session::launch(Box::new(store.clone()), dispatch);
    let hwnd = session.hwnd;
    select_account(hwnd, 0);
    wait_until(
        || text_of(hwnd, ID_ACTIVE_SUMMARY).contains("Alpha"),
        "Alpha selected",
        Duration::from_secs(3),
    );

    store.add("slot-0", "Aardvark", TOKEN_C);
    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    respond_to_confirmation(dialog, false);
    wait_until(
        || text_of(hwnd, ID_FEEDBACK).contains("cancelled"),
        "cancelled after external add",
        Duration::from_secs(3),
    );
    wait_until(
        || list_rows(hwnd).0.len() == 3,
        "listbox rebuilt on click_apply",
        Duration::from_secs(3),
    );
    let (rows, selected) = list_rows(hwnd);
    assert_eq!(rows, vec!["Aardvark", "Alpha", "Bravo"]);
    assert_eq!(selected, 1, "selected row must stay on Alpha after rebuild");

    post_apply(hwnd);
    let dialog = wait_confirm_dialog();
    store.add("slot-00", "Aardvark2", TOKEN_C);
    respond_to_confirmation(dialog, true);
    wait_until(
        || text_of(hwnd, ID_RESULT_SUMMARY).contains("Partial"),
        "partial result after rebuild",
        Duration::from_secs(5),
    );
    wait_until(
        || list_rows(hwnd).0.len() == 4,
        "listbox rebuilt on confirm_pending",
        Duration::from_secs(3),
    );
    let (rows, selected) = list_rows(hwnd);
    assert_eq!(rows, vec!["Aardvark", "Aardvark2", "Alpha", "Bravo"]);
    assert_eq!(
        selected, 2,
        "selected row must stay on Alpha after confirm rebuild"
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(session.close(), Ok(()));
}
