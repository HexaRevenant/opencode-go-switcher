"""Native GTK 3 desktop window for OpenCode Go Switcher.

Run with ``python3 -B app.py``. The two token slots are stored only in the
user's Secret Service keyring; dispatch reuses fleet.py and receiver.py.
Importing this module creates no windows, files, keyring connections, or
network activity.
"""

import threading

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk

import fleet
import receiver


SLOTS = ("A", "B")
DESCRIPTION = (
    "La aplicación enviará la clave elegida por SSH a los equipos "
    "seleccionados. Requiere confiar en cada destino."
)
WINDOWS_77_USERNAME_PREFILL = "stramonium"
RESTART_ACTION = (
    "After applying, restart Pi, Gentle Shell, Hermes, Token Bar, OpenCode, "
    "and Rune, including any Hermes gateway, or open a new session, so "
    "they load the new credential."
)
SECRET_SCHEMA_NAME = "org.opencode-go-switcher.tokens"
SCHEMA_ATTRIBUTE = "slot"
KEYRING_ERRORS = {
    "locked": (
        "Secret Service keyring is locked. Unlock your keyring, then click Retry."
    ),
    "unavailable": (
        "Secret Service keyring is unavailable. Start a Secret Service keyring "
        "provider, then click Retry."
    ),
    "failed": (
        "The keyring operation failed. Check that your keyring is unlocked, "
        "then click Retry."
    ),
}
SAVE_ERRORS = {
    "locked": "Unlock the Secret Service keyring and try again.",
    "unavailable": (
        "The Secret Service keyring is unavailable; check that it is running "
        "and unlocked, then try again."
    ),
    "failed": "The keyring operation failed; try again.",
}
TOKEN_RULE = (
    "Token was not saved: use 1-512 characters from "
    "A-Z a-z 0-9 . _ ~ + / : @ = -."
)
REASON_TEXT = {
    "updated": "updated",
    "shared_with_pi": "shared with Pi profile",
    "profile_missing": "profile missing",
    "linked_to_missing_pi": "linked Pi profile missing",
    "corrupt_json": "corrupt JSON",
    "corrupt_env": "corrupt .env",
    "ambiguous_credential": "ambiguous credential",
    "ambiguous_env_key": "ambiguous .env key",
    "symlink_refused": "symlink refused",
    "unsupported_custom_home": "custom home unsupported",
    "config_invalid": "invalid config",
    "shared_profile_failed": "shared profile failed",
    "not_attempted": "not attempted",
    "read_failed": "read failed",
    "write_failed": "write failed",
    "not_a_directory": "not a directory",
    "not_regular_file": "not a regular file",
    "file_too_large": "file too large",
    "internal_error": "internal error",
    "unsupported_override": "unsupported override",
    "invalid_service_registration": "invalid service registration",
    "unsafe_service_registration": "unsafe service registration",
    "service_unavailable": "service unavailable",
    "service_mismatch": "service mismatch",
    "service_protocol_error": "service protocol error",
    "credential_rejected": "credential rejected",
    "credential_conflict": "credential conflict",
    "activation_failed": "activation failed",
    "credential_unverified": "credential unverified",
    "client_skipped": "some clients skipped",
    "client_failed": "some clients failed",
    "no_profiles": "no profiles found",
    "ssh_failed": "SSH failed",
    "timeout": "SSH timed out",
    "invalid_response": "invalid remote reply",
    "local_failed": "local update failed",
}
RESULT_SUMMARIES = {
    "updated": (
        "Complete — all selected clients updated",
        "Every selected device updated Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune.",
    ),
    "partial": (
        "Partial — some selected devices or clients were not updated",
        "Not all selected devices or clients were updated; this is not full success.",
    ),
    "no_profiles": (
        "No profiles found — nothing was updated",
        "No existing supported profiles were found on the selected devices.",
    ),
    "failed": (
        "Failed — no clients were updated",
        "No selected client was updated. Review the device outcomes below.",
    ),
    "invalid_input": (
        "Invalid input — nothing was changed",
        "Check the selected devices, usernames, and saved token, then try again.",
    ),
}


class KeyringError(Exception):
    """Fixed, sanitized keyring failure reason."""

    def __init__(self, reason="unavailable"):
        super().__init__(reason)
        self.reason = reason


def _keyring_reason(exc):
    if isinstance(exc, KeyringError) and exc.reason == "locked":
        return "locked"
    if isinstance(exc, KeyringError) and exc.reason in ("unavailable", "failed"):
        return exc.reason
    return "unavailable"


def _secret_failure_reason(exc):
    """Classify a libsecret failure without ever displaying its text."""
    return "locked" if "lock" in str(exc).lower() else "unavailable"


def _secret_module():
    gi.require_version("Secret", "1")
    from gi.repository import Secret

    return Secret


class KeyringStore:
    """Store the A/B tokens in the user's Secret Service keyring only."""

    def __init__(self):
        self._secret = None
        self._schema = None

    def _init(self):
        if self._schema is None:
            secret = _secret_module()
            schema = secret.Schema.new(
                SECRET_SCHEMA_NAME,
                secret.SchemaFlags.NONE,
                {SCHEMA_ATTRIBUTE: secret.SchemaAttributeType.STRING},
            )
            self._secret, self._schema = secret, schema
        return self._secret, self._schema

    def _attrs(self, slot):
        if slot not in SLOTS:
            raise KeyringError("unavailable")
        return {SCHEMA_ATTRIBUTE: slot}

    def load(self, slot):
        attrs = self._attrs(slot)
        try:
            secret, schema = self._init()
            return secret.password_lookup_sync(schema, attrs, None)
        except Exception as exc:
            raise KeyringError(_secret_failure_reason(exc)) from None

    def save(self, slot, token):
        attrs = self._attrs(slot)
        try:
            secret, schema = self._init()
            stored = secret.password_store_sync(
                schema,
                attrs,
                secret.COLLECTION_DEFAULT,
                "OpenCode Go token slot " + slot,
                token,
                None,
            )
        except Exception as exc:
            raise KeyringError(_secret_failure_reason(exc)) from None
        if not stored:
            raise KeyringError("failed")


class SwitcherApp:
    """GTK desktop window with injectable keyring store and dispatch seam."""

    def __init__(self, store=None, dispatch=None):
        self.store = KeyringStore() if store is None else store
        self._dispatch = fleet.dispatch if dispatch is None else dispatch
        self.devices = fleet.list_devices()
        self._device_by_id = {device["id"]: device for device in self.devices}
        self._tokens = {"A": None, "B": None}
        self._slot_invalid = {"A": False, "B": False}
        self._selected_slot = "A"
        self._keyring_error = None
        self._keyring_failed = False
        self._running = False
        self._dispatch_count = 0
        self._destroyed = False
        self._syncing = False
        self.confirm_dialog = None
        self._selection_snapshot = ()
        self._slot_snapshot = "A"
        self._usernames_snapshot = {}
        self._dispatch_thread = None
        self._build_ui()
        self._load_slots()

    @property
    def running(self):
        return self._running

    # -- UI construction -------------------------------------------------

    def _build_ui(self):
        self.window = Gtk.Window(title="OpenCode Go Switcher")
        self.window.set_default_size(1040, 700)
        self.window.set_border_width(8)
        self.window.connect("destroy", self._on_destroy)
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        outer.set_border_width(4)
        self.window.add(outer)

        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        title = Gtk.Label()
        title.set_markup("<span size='x-large' weight='bold'>OpenCode Go Switcher</span>")
        title.set_xalign(0.0)
        header.pack_start(title, False, False, 0)
        subtitle = self._label(
            "Switch the OpenCode Go key for Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune."
        )
        subtitle.set_valign(Gtk.Align.CENTER)
        header.pack_start(subtitle, True, True, 0)
        outer.pack_start(header, False, False, 0)

        self.keyring_banner = Gtk.Box(
            orientation=Gtk.Orientation.HORIZONTAL, spacing=8
        )
        self.keyring_message = self._label("")
        self.retry_button = Gtk.Button(label="Retry")
        self._accessible(self.retry_button, "Retry loading token slots from keyring")
        self.retry_button.connect("clicked", self._on_retry_clicked)
        self.keyring_banner.pack_start(self.keyring_message, True, True, 0)
        self.keyring_banner.pack_start(self.retry_button, False, False, 0)
        outer.pack_start(self.keyring_banner, False, False, 0)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        scroller.set_hexpand(True)
        outer.pack_start(scroller, True, True, 0)
        content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        content.set_border_width(2)
        scroller.add(content)
        left_column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        left_column.set_size_request(430, -1)
        right_column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        right_column.set_hexpand(True)
        content.pack_start(left_column, False, False, 0)
        content.pack_start(right_column, True, True, 0)

        slot_frame = Gtk.Frame(label="Token slots (keyring)")
        slot_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        slot_box.set_border_width(6)
        slot_frame.add(slot_box)
        radio_row = Gtk.Box(spacing=10)
        self.slot_radios = {}
        self.slot_state_labels = {}
        first_radio = None
        for slot in SLOTS:
            radio = Gtk.RadioButton.new_with_label_from_widget(
                first_radio, "Slot " + slot
            )
            if first_radio is None:
                first_radio = radio
            self.slot_radios[slot] = radio
            self._accessible(radio, "Token slot " + slot)
            radio.connect("toggled", self._on_slot_toggled, slot)
            radio_row.pack_start(radio, False, False, 0)
            state = self._label("", wrap=False)
            self.slot_state_labels[slot] = state
            radio_row.pack_start(state, False, False, 0)
        slot_box.pack_start(radio_row, False, False, 0)

        entry_row = Gtk.Box(spacing=6)
        self.token_entry = Gtk.Entry()
        self.token_entry.set_visibility(False)
        self.token_entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        self.token_entry.set_placeholder_text("OpenCode Go token (masked)")
        self.token_entry.set_width_chars(24)
        self.token_entry.set_hexpand(True)
        self._accessible(self.token_entry, "OpenCode Go token for selected slot")
        entry_row.pack_start(self.token_entry, True, True, 0)
        self.save_button = Gtk.Button(label="Save to slot A")
        self._accessible(self.save_button, "Save token to selected slot")
        self.save_button.connect("clicked", self._on_save_clicked)
        entry_row.pack_start(self.save_button, False, False, 0)
        slot_box.pack_start(entry_row, False, False, 0)
        slot_box.pack_start(
            self._label("Saving stores only the selected slot; it does not apply it."),
            False,
            False,
            0,
        )
        left_column.pack_start(slot_frame, False, False, 0)

        devices_frame = Gtk.Frame(label="Devices")
        devices_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        devices_box.set_border_width(6)
        devices_frame.add(devices_box)
        self.select_all_check = Gtk.CheckButton(label="All devices")
        self._accessible(self.select_all_check, "Select all devices")
        self.select_all_check.connect("toggled", self._on_select_all_toggled)
        devices_box.pack_start(self.select_all_check, False, False, 0)
        devices_box.pack_start(
            self._label("Labels are assumptions; connection status is not checked."),
            False,
            False,
            0,
        )
        device_grid = Gtk.Grid(column_spacing=8, row_spacing=4)
        self.device_checks = {}
        self.username_entries = {}
        for row, device in enumerate(self.devices):
            addresses = " / ".join(device["addresses"])
            suffix = " (local controller)" if device.get("local_controller") else ""
            check = Gtk.CheckButton(label=f"{device['label']} — {addresses}{suffix}")
            self._accessible(check, f"Select {device['label']} at {addresses}")
            check.connect("toggled", self._on_device_toggled)
            self.device_checks[device["id"]] = check
            device_grid.attach(check, 0, row, 1, 1)
            username = Gtk.Entry()
            username.set_placeholder_text("SSH user (optional)")
            username.set_width_chars(15)
            if device["id"] == "unnamed":
                username.set_text(WINDOWS_77_USERNAME_PREFILL)
            self._accessible(
                username, f"SSH username override for {device['label']}"
            )
            username.connect("changed", self._on_username_changed)
            self.username_entries[device["id"]] = username
            device_grid.attach(username, 1, row, 1, 1)
        devices_box.pack_start(device_grid, False, False, 0)
        left_column.pack_start(devices_frame, False, False, 0)

        right_column.pack_start(
            self._label(
                "Applying sends the saved slot over SSH to selected remote "
                "machines; Legion updates locally when it is this machine. "
                "You will confirm the slot and targets first."
            ),
            False,
            False,
            0,
        )
        right_column.pack_start(
            self._label(
                "Rune updates require an installed, authenticated default local "
                "Rune service; open Rune if it is needed."
            ),
            False,
            False,
            0,
        )
        results_frame = Gtk.Frame(label="Results")
        results_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        results_box.set_border_width(6)
        results_frame.add(results_box)
        self.result_summary = self._label("No results yet.")
        results_box.pack_start(self.result_summary, False, False, 0)
        self.result_detail = self._label("")
        results_box.pack_start(self.result_detail, False, False, 0)
        self.results_grid = Gtk.Grid(column_spacing=10, row_spacing=4)
        self.results_grid.set_hexpand(True)
        self.results_grid.set_size_request(760, -1)
        self.results_scroller = Gtk.ScrolledWindow()
        self.results_scroller.set_policy(
            Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC
        )
        self.results_scroller.add(self.results_grid)
        results_box.pack_start(self.results_scroller, False, False, 0)
        self.result_restart = self._label("")
        results_box.pack_start(self.result_restart, False, False, 0)
        right_column.pack_start(results_frame, False, False, 0)

        footer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        footer_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.apply_hint = self._label("")
        self.apply_hint.set_hexpand(True)
        self.apply_hint.set_valign(Gtk.Align.CENTER)
        footer_row.pack_start(self.apply_hint, True, True, 0)
        self.apply_button = Gtk.Button(label="Apply slot A…")
        self._accessible(
            self.apply_button,
            "Apply saved token from selected slot to selected devices",
        )
        self.apply_button.get_style_context().add_class("suggested-action")
        self.apply_button.set_size_request(220, -1)
        self.apply_button.set_valign(Gtk.Align.CENTER)
        self.apply_button.connect("clicked", self._on_apply_clicked)
        footer_row.pack_start(self.apply_button, False, False, 0)
        footer.pack_start(footer_row, False, False, 0)
        self.feedback_label = self._label("")
        footer.pack_start(self.feedback_label, False, False, 0)
        outer.pack_start(footer, False, False, 0)

        self._set_keyring_error(None)
        self._refresh_slot_ui()

    @staticmethod
    def _label(text="", wrap=True, max_width_chars=None):
        label = Gtk.Label(label=text)
        label.set_xalign(0.0)
        label.set_line_wrap(wrap)
        if max_width_chars is not None:
            label.set_max_width_chars(max_width_chars)
        return label

    @staticmethod
    def _accessible(widget, name):
        accessible = widget.get_accessible()
        if accessible is not None:
            accessible.set_name(name)

    # -- keyring state ---------------------------------------------------

    def _load_slots(self):
        self._tokens = {"A": None, "B": None}
        self._slot_invalid = {"A": False, "B": False}
        self._set_keyring_error(None)
        self._clear_results()
        try:
            values = {slot: self.store.load(slot) for slot in SLOTS}
        except Exception as exc:
            self._keyring_failed = True
            self._set_keyring_error(_keyring_reason(exc))
            self._refresh_slot_ui()
            return
        self._keyring_failed = False
        invalid_slots = []
        for slot in SLOTS:
            value = values[slot]
            if value is None:
                continue
            if receiver._valid_token(value):
                self._tokens[slot] = value
            else:
                self._slot_invalid[slot] = True
                invalid_slots.append(slot)
        if invalid_slots:
            self.feedback_label.set_text(
                "Stored token in slot "
                + ", ".join(invalid_slots)
                + " is invalid. Replace it below or choose another slot."
            )
        self._refresh_slot_ui()

    def _set_keyring_error(self, reason):
        self._keyring_error = reason
        if reason is None:
            self.keyring_message.set_text("")
        else:
            self.keyring_message.set_text(
                KEYRING_ERRORS.get(reason, KEYRING_ERRORS["unavailable"])
            )
        self._sync_keyring_visibility()

    def _sync_keyring_visibility(self):
        visible = self._keyring_error is not None
        if hasattr(self, "keyring_message"):
            self.keyring_message.set_visible(visible)
            self.retry_button.set_visible(visible)
            self.keyring_banner.set_visible(visible)

    def _refresh_slot_ui(self):
        for slot in SLOTS:
            if self._keyring_failed:
                state = "Not loaded"
            elif self._slot_invalid[slot]:
                state = "Invalid stored value"
            elif self._tokens[slot] is None:
                state = "Empty"
            else:
                state = "Saved in keyring"
            self.slot_state_labels[slot].set_text(state)
        self._update_controls()

    def _update_controls(self):
        slot = self._selected_slot
        selected = self._selected_ids()
        keyring_ok = not self._keyring_failed
        has_token = self._tokens.get(slot) is not None and keyring_ok
        editable = not self._running
        for widget in (self.token_entry, self.save_button):
            widget.set_sensitive(editable and keyring_ok)
        for widget in (
            self.slot_radios["A"],
            self.slot_radios["B"],
            self.retry_button,
            self.select_all_check,
            *self.device_checks.values(),
            *self.username_entries.values(),
        ):
            widget.set_sensitive(editable)
        self.apply_button.set_sensitive(
            editable
            and keyring_ok
            and has_token
            and bool(selected)
            and self.confirm_dialog is None
        )
        self.save_button.set_label("Save to slot " + slot)
        self.apply_button.set_label("Apply slot " + slot + "…")
        if self._running:
            hint = f"Updating {self._dispatch_count} selected device(s)…"
        elif self._keyring_failed:
            hint = "Resolve the keyring message and click Retry before applying."
        elif not selected:
            hint = "Select at least one device."
        elif not has_token:
            if self._slot_invalid.get(slot):
                hint = "Replace the invalid stored value in the selected slot first."
            else:
                hint = "Save a token to the selected slot first."
        else:
            hint = (
                f"Ready to apply slot {slot} to {len(selected)} selected "
                "device(s); confirmation is required."
            )
        self.apply_hint.set_text(hint)

    # -- selection and handlers -----------------------------------------

    def _selected_ids(self):
        return [
            device["id"]
            for device in self.devices
            if self.device_checks[device["id"]].get_active()
        ]

    def _selected_usernames(self, selected_ids):
        usernames = {}
        for device_id in selected_ids:
            value = self.username_entries[device_id].get_text().strip()
            if value:
                usernames[device_id] = value
        return usernames

    def _clear_results(self):
        if self._running:
            return
        self._remove_children(self.results_grid)
        self.result_summary.set_text("No results yet.")
        self.result_detail.set_text("")
        self.result_restart.set_text("")

    @staticmethod
    def _remove_children(container):
        for child in container.get_children():
            container.remove(child)
            child.destroy()

    def _sync_select_all(self):
        states = [c.get_active() for c in self.device_checks.values()]
        self._syncing = True
        try:
            self.select_all_check.set_active(bool(states) and all(states))
        finally:
            self._syncing = False

    def _restore_snapshots(self):
        self._syncing = True
        try:
            for device in self.devices:
                device_id = device["id"]
                self.device_checks[device_id].set_active(
                    device_id in self._selection_snapshot
                )
                self.username_entries[device_id].set_text(
                    self._usernames_snapshot.get(device_id, "")
                )
            states = [c.get_active() for c in self.device_checks.values()]
            self.select_all_check.set_active(bool(states) and all(states))
            self.slot_radios[self._slot_snapshot].set_active(True)
        finally:
            self._syncing = False

    def _on_slot_toggled(self, radio, slot):
        if self._syncing or not radio.get_active():
            return
        if self._running:
            self._restore_snapshots()
            return
        if self._selected_slot != slot:
            self._selected_slot = slot
            self.feedback_label.set_text("")
            self._clear_results()
            self._refresh_slot_ui()

    def _on_device_toggled(self, _check):
        if self._syncing:
            return
        if self._running:
            self._restore_snapshots()
            return
        self._sync_select_all()
        self._clear_results()
        self._update_controls()

    def _on_select_all_toggled(self, check):
        if self._syncing:
            return
        if self._running:
            self._restore_snapshots()
            return
        active = check.get_active()
        self._syncing = True
        try:
            for device_check in self.device_checks.values():
                device_check.set_active(active)
        finally:
            self._syncing = False
        self._clear_results()
        self._update_controls()

    def _on_username_changed(self, _entry):
        if self._syncing:
            return
        if self._running:
            self._restore_snapshots()
            return
        self._clear_results()

    def _on_save_clicked(self, _button):
        if self._running or self._keyring_failed:
            return
        slot = self._selected_slot
        token = self.token_entry.get_text()
        try:
            if not receiver._valid_token(token):
                self.feedback_label.set_text(TOKEN_RULE)
                return
            try:
                self.store.save(slot, token)
            except Exception as exc:
                reason = _keyring_reason(exc)
                self.feedback_label.set_text(
                    f"Token was not saved to slot {slot}. "
                    + SAVE_ERRORS.get(reason, SAVE_ERRORS["unavailable"])
                    + " Your token field was cleared; try again."
                )
                return
            self._tokens[slot] = token
            self._slot_invalid[slot] = False
            self.feedback_label.set_text(
                f"Token saved to slot {slot} in the keyring. "
                "It has not been applied to any device."
            )
            self._clear_results()
            self._refresh_slot_ui()
        finally:
            self.token_entry.set_text("")

    def _on_retry_clicked(self, _button):
        if self._running:
            return
        self.feedback_label.set_text("")
        self._load_slots()

    # -- apply confirmation and background dispatch ----------------------

    def _on_apply_clicked(self, _button):
        if self._running or self._keyring_failed or self.confirm_dialog is not None:
            return
        slot = self._selected_slot
        token = self._tokens.get(slot)
        if token is None:
            self.feedback_label.set_text(
                "No saved token in the selected slot. Save a token first."
            )
            self._update_controls()
            return
        selected_ids = self._selected_ids()
        if not selected_ids:
            self.feedback_label.set_text("Select at least one device first.")
            self._update_controls()
            return
        usernames = self._selected_usernames(selected_ids)
        dialog = Gtk.Dialog()
        dialog.set_title("Confirm credential update")
        dialog.set_transient_for(self.window)
        dialog.set_modal(True)
        dialog.set_destroy_with_parent(True)
        dialog.set_default_size(640, 360)
        dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
        apply_dialog_button = dialog.add_button(
            "Apply credential", Gtk.ResponseType.OK
        )
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        self._accessible(dialog, "Confirm credential update")
        self._accessible(
            apply_dialog_button, "Apply saved credential to selected devices"
        )
        content = dialog.get_content_area()
        content.set_border_width(12)
        content.set_spacing(8)
        content.pack_start(
            self._label(
                f"Chosen credential: slot {slot} (saved in the system keyring; "
                "the token value is never shown)."
            ),
            False,
            False,
            0,
        )
        content.pack_start(
            self._label(f"Selected targets ({len(selected_ids)}):"),
            False,
            False,
            0,
        )
        for device in self.devices:
            if device["id"] not in selected_ids:
                continue
            addresses = " / ".join(device["addresses"])
            line = f"• {device['label']} — {addresses}"
            username = usernames.get(device["id"])
            if device.get("local_controller"):
                line += " (local controller; updates locally when it is this machine)"
                if username:
                    line += f" (SSH username if remote: {username})"
            elif username:
                line += f" (SSH username: {username})"
            else:
                line += " (SSH; default user)"
            content.pack_start(self._label(line), False, False, 0)
        content.pack_start(self._label(DESCRIPTION), False, False, 0)
        content.pack_start(
            self._label(
                "Clients updated: Pi, Gentle Shell, Hermes, Token Bar, OpenCode, "
                "and Rune. Rune updates require an installed, authenticated "
                "default local Rune service on each target; open Rune first if "
                "it is not running."
            ),
            False,
            False,
            0,
        )
        content.pack_start(
            self._label(
                "This will send the saved credential for the chosen slot over SSH "
                "to the selected remote machines; the local controller updates "
                "locally. Nothing has been applied yet."
            ),
            False,
            False,
            0,
        )
        dialog.connect(
            "response",
            self._on_confirm_response,
            slot,
            token,
            tuple(selected_ids),
            dict(usernames),
        )
        dialog.connect("delete-event", self._on_confirm_delete)
        self.confirm_dialog = dialog
        self._update_controls()
        dialog.show_all()

    def _on_confirm_delete(self, dialog, _event):
        dialog.response(Gtk.ResponseType.CANCEL)
        return True

    def _on_confirm_response(
        self, dialog, response, slot, token, selected_ids, usernames
    ):
        if self.confirm_dialog is not dialog:
            return
        self.confirm_dialog = None
        dialog.destroy()
        if (
            response != Gtk.ResponseType.OK
            or self._running
            or slot != self._selected_slot
            or self._tokens.get(slot) != token
            or tuple(self._selected_ids()) != selected_ids
            or self._selected_usernames(selected_ids) != usernames
        ):
            self.feedback_label.set_text(
                "Confirmation cancelled — nothing was applied."
            )
            self._update_controls()
            return
        self._start_dispatch(slot, token, selected_ids, usernames)

    def _start_dispatch(self, slot, token, selected_ids, usernames):
        self._running = True
        self._dispatch_count = len(selected_ids)
        self._selection_snapshot = tuple(selected_ids)
        self._slot_snapshot = slot
        self._usernames_snapshot = self._selected_usernames(
            [device["id"] for device in self.devices]
        )
        self._remove_children(self.results_grid)
        self.result_summary.set_text(
            f"Updating {len(selected_ids)} selected device(s) with slot {slot}…"
        )
        self.result_detail.set_text(
            "Update in progress in the background; selection and slot controls "
            "are locked until it finishes."
        )
        self.result_restart.set_text("")
        self.feedback_label.set_text("")
        self._update_controls()
        worker = threading.Thread(
            target=self._worker,
            args=(token, slot, tuple(selected_ids), dict(usernames)),
            daemon=True,
            name="opencode-go-dispatch",
        )
        self._dispatch_thread = worker
        worker.start()

    def _worker(self, token, slot, selected_ids, usernames):
        try:
            report = self._dispatch(
                token,
                selection=selected_ids,
                usernames=usernames or None,
            )
        except Exception:
            GLib.idle_add(self._complete_dispatch, slot, None, True)
            return
        GLib.idle_add(self._complete_dispatch, slot, report, False)

    def _complete_dispatch(self, slot, report, failed):
        if self._destroyed:
            return False
        self._running = False
        if failed or not isinstance(report, dict):
            self._render_unexpected_failure()
        else:
            self._render_report(slot, report)
        self._update_controls()
        return False

    @staticmethod
    def _client_cell(client):
        if not isinstance(client, dict):
            return "Unknown status"
        status = client.get("status")
        reason = client.get("reason")
        if not isinstance(reason, str):
            reason = ""
        if status == "updated":
            return "Updated" + (
                " (shared with Pi profile)" if reason == "shared_with_pi" else ""
            )
        phrase = REASON_TEXT.get(reason, "unknown reason")
        if status == "skipped":
            return "Skipped — " + phrase
        if status == "failed":
            return "Failed — " + phrase
        return "Unknown status"

    @staticmethod
    def _device_result_cell(device):
        result = device.get("result") if isinstance(device, dict) else None
        reason = device.get("reason") if isinstance(device, dict) else None
        if not isinstance(reason, str):
            reason = ""
        if result == "updated":
            return "Updated"
        if result == "partial":
            return "Partial — " + REASON_TEXT.get(reason, "incomplete")
        if result == "no_profiles":
            return "No profiles found"
        if result == "failed":
            return "Failed — " + REASON_TEXT.get(reason, "unknown reason")
        return "Unknown result"

    def _device_cell(self, device):
        device_id = device.get("id") if isinstance(device, dict) else None
        info = self._device_by_id.get(device_id)
        if info is None:
            return "Unknown device"
        text = f"{info['label']} — {' / '.join(info['addresses'])}"
        transport = device.get("transport")
        reported = device.get("address")
        if transport == "local":
            text += " — local update"
        elif transport == "ssh":
            text += " — SSH"
            if isinstance(reported, str) and reported in info["addresses"]:
                text += " at " + reported
        return text

    def _render_unexpected_failure(self):
        self._remove_children(self.results_grid)
        self.result_summary.set_text("Dispatch failed — unexpected error.")
        self.result_detail.set_text(
            "No credentials are shown. Check SSH access and the keyring, then try again."
        )
        self.result_restart.set_text("")

    def _render_report(self, slot, report):
        self._remove_children(self.results_grid)
        result = report.get("result") if isinstance(report, dict) else None
        if not isinstance(result, str) or result not in RESULT_SUMMARIES:
            self._render_unexpected_failure()
            return
        title, detail = RESULT_SUMMARIES[result]
        self.result_summary.set_text(f"Slot {slot} result: {title}")
        devices = report.get("devices")
        if not isinstance(devices, list) or not devices:
            self.result_detail.set_text(detail + " No device results were returned.")
            self.result_restart.set_text("")
            return
        hint = self._rune_hint(devices)
        self.result_detail.set_text(detail + (" " + hint if hint else ""))
        headers = (
            "Device",
            "Pi",
            "Gentle Shell",
            "Hermes",
            "Token Bar",
            "OpenCode",
            "Rune",
            "Device result",
        )
        for column, text in enumerate(headers):
            header = Gtk.Label()
            header.set_markup(f"<b>{text}</b>")
            header.set_xalign(0.0)
            self.results_grid.attach(header, column, 0, 1, 1)
        for row, device in enumerate(devices, start=1):
            self.results_grid.attach(
                self._label(self._device_cell(device), max_width_chars=18),
                0,
                row,
                1,
                1,
            )
            clients = device.get("clients") if isinstance(device, dict) else None
            if not isinstance(clients, dict):
                clients = {}
            for column, key in enumerate(
                ("pi", "gentle_shell", "hermes", "token_bar", "opencode", "rune"),
                start=1,
            ):
                self.results_grid.attach(
                    self._label(
                        self._client_cell(clients.get(key)),
                        max_width_chars=12,
                    ),
                    column,
                    row,
                    1,
                    1,
                )
            self.results_grid.attach(
                self._label(
                    self._device_result_cell(device), max_width_chars=14
                ),
                7,
                row,
                1,
                1,
            )
        self.result_restart.set_text(RESTART_ACTION)
        self.results_grid.show_all()

    @staticmethod
    def _rune_hint(devices):
        missing = unavailable = False
        for device in devices:
            clients = device.get("clients") if isinstance(device, dict) else None
            rune = clients.get("rune") if isinstance(clients, dict) else None
            if not isinstance(rune, dict):
                continue
            status = rune.get("status")
            reason = rune.get("reason")
            if status == "skipped" and reason == "profile_missing":
                missing = True
            elif status == "failed":
                unavailable = True
        if missing:
            return (
                "Rune profile missing: open Rune on the target device to "
                "register its local service, then apply again."
            )
        if unavailable:
            return (
                "Rune service unavailable or rejected the update: open Rune "
                "and check its registered local service, then apply again."
            )
        return ""

    def _on_destroy(self, _widget):
        self._destroyed = True
        self._tokens = {"A": None, "B": None}
        dialog = self.confirm_dialog
        self.confirm_dialog = None
        if dialog is not None:
            try:
                dialog.destroy()
            except Exception:
                pass

    # -- window ----------------------------------------------------------

    def show(self):
        self.window.show_all()
        self._sync_keyring_visibility()
        self._update_controls()
        self.token_entry.grab_focus()


def main(argv=None):
    app = SwitcherApp()
    app.show()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
